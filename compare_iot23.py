"""Compare saved Mac snapshots (local-captures/) with labeled IoT-23 traffic.

Each scenario's malicious five-minute windows are added on top of a held-out Mac
window, then scored against a baseline fitted on the other Mac windows.
"""
import argparse
from collections import Counter, defaultdict
from pathlib import Path

import numpy as np

from behavior import BehaviorModel, MIN_HISTORY
from import_captures import captured_at
from monitor import INTERVAL, WINDOW, accumulate, parse_snapshot

ROOT = Path(__file__).parent
SAMPLE = 200  # attack windows drawn per scenario


def mac_windows(folder):
    files = sorted((t, p) for p in Path(folder).glob("sockets-*.csv")
                   if (t := captured_at(p)) is not None)
    windows = []
    for (start, first), (end, second) in zip(files, files[1:]):
        if abs(end-start-WINDOW) <= 3*INTERVAL:
            values = [0, 0, 0]
            accumulate(parse_snapshot(first.read_text()), parse_snapshot(second.read_text()),
                       values, Counter(), set(), lambda label: label)
            windows.append(values)
    return np.array(windows)


def iot_windows(path):
    """Return (benign, malicious) windows of [connections, upload, download] per source host.

    A window holding any malicious flow counts as malicious, and keeps only
    those flows so the overlay adds attack traffic alone.
    """
    windows = defaultdict(lambda: ([0, 0, 0], [0, 0, 0]))
    fields, hosts = [], Counter()
    with path.open() as source:
        for line in source:
            if line.startswith("#fields"):
                fields = line.split()[1:]
                continue
            if line.startswith("#"):
                continue
            parts = line.split()
            if len(parts) != len(fields):  # cut off by the download size cap
                continue
            row = dict(zip(fields, parts))
            label = row["label"].lower()
            if label not in ("benign", "malicious") or row["proto"] not in ("tcp", "udp"):
                continue
            # The captured device is on the LAN; ignore inbound flows from outside.
            if not row["id.orig_h"].startswith("192.168."):
                continue
            up, down = row["orig_ip_bytes"], row["resp_ip_bytes"]
            if not (up.isdigit() and down.isdigit()):
                continue
            hosts[row["id.orig_h"]] += 1
            key = (row["id.orig_h"], int(float(row["ts"])) // WINDOW)
            bucket = windows[key][label == "malicious"]
            for i, value in enumerate((1, int(up), int(down))):
                bucket[i] += value
    if not hosts:
        return np.empty((0, 3)), np.empty((0, 3))
    device = hosts.most_common(1)[0][0]
    mine = [v for (host, _), v in sorted(windows.items()) if host == device]
    bad = np.array([m for _, m in mine if m[0]]).reshape(-1, 3)
    good = np.array([b for b, m in mine if not m[0]]).reshape(-1, 3)
    return good, bad


def row(name, x, extra=""):
    if not len(x):
        print(f"{name:<34}{0:>8}{'-':>10}{'-':>12}{'-':>12}{extra}")
        return
    c, u, d = np.median(x, axis=0)
    print(f"{name:<34}{len(x):>8}{c:>10,.0f}{u:>12,.0f}{d:>12,.0f}{extra}")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--captures", type=Path, default=ROOT / "local-captures")
    p.add_argument("--iot", type=Path, default=ROOT / "data/iot23")
    args = p.parse_args()

    mac = mac_windows(args.captures)
    if len(mac) <= MIN_HISTORY:
        p.exit(1, f"Need more than {MIN_HISTORY} Mac windows, found {len(mac)}\n")

    # Leave one out: each Mac window is scored by a model that never saw it.
    models = [BehaviorModel(np.delete(mac, i, axis=0)) for i in range(len(mac))]
    false_alerts = sum(m.score([w])[0]["score"] >= 40 for m, w in zip(models, mac))

    scenarios = sorted(args.iot.glob("*/conn.log.labeled"),
                       key=lambda f: ("Malware" in f.parent.name, int(f.parent.name.split("-")[-2])))
    print(f"{'Source':<34}{'windows':>8}{'conns':>10}{'up bytes':>12}{'down bytes':>12}  detected on Mac")
    print("(conns and bytes are medians per 5-minute window)\n")
    row("Your Mac", mac)
    rng = np.random.default_rng(42)
    for path in scenarios:
        good, bad = iot_windows(path)
        name = path.parent.name.replace("CTU-", "").replace("-Capture", "")
        if "Honeypot" in path.parent.name:
            row(name + " (benign)", good)
            continue
        if not len(bad):
            row(name, bad)
            continue
        pick = bad[rng.choice(len(bad), min(SAMPLE, len(bad)), replace=False)]
        hits = [r["score"] >= 40 for m, w in zip(models, mac) for r in m.score(w + pick)]
        row(name, bad, f"  {np.mean(hits):>6.0%}")
    print(f"\nMac windows alerting with no attack added: {false_alerts}/{len(mac)} "
          f"({false_alerts/len(mac):.0%}). Compare detection rates against this.")


if __name__ == "__main__":
    main()
