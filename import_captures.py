"""Build a private device profile from saved nettop snapshots (local-captures/)."""
import argparse
from collections import Counter
from datetime import datetime
import os
from pathlib import Path

from monitor import DEFAULT_ROOT, INTERVAL, WINDOW, accumulate, assess, parse_snapshot
from private_store import Store

# Snapshots are five minutes apart, unlike live collection, so they get their own store.
IMPORT_ROOT = DEFAULT_ROOT / "imported"


def captured_at(path):
    try:
        return datetime.strptime(path.name, "sockets-%Y%m%d-%H%M%S.csv").timestamp()
    except ValueError:
        return None


def load(folder, store):
    """Turn each pair of snapshots about five minutes apart into one window."""
    files = sorted((t, p) for p in Path(folder).glob("sockets-*.csv")
                   if (t := captured_at(p)) is not None)
    done = {r["end"] for r in store.rows()}
    added = 0
    for (start, first), (end, second) in zip(files, files[1:]):
        if abs(end-start-WINDOW) > 3*INTERVAL or int(end) in done:
            continue
        values, ips, peers = [0, 0, 0], Counter(), set()
        accumulate(parse_snapshot(first.read_text()), parse_snapshot(second.read_text()),
                   values, ips, peers, store.alias)
        assess(store, dict(device=store.alias("this-mac"), kind="Mac", values=values,
                           local_ip=ips.most_common(1)[0][0] if ips else None,
                           peers=sorted(peers), seconds=round(end-start)), int(end))
        added += 1
    return added


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("folder", type=Path, nargs="?", default=Path(__file__).parent / "local-captures")
    p.add_argument("--store", type=Path, default=IMPORT_ROOT)
    args = p.parse_args()
    os.umask(0o077)
    store = Store(args.store)
    print(f"Added {load(args.folder, store)} windows.")
    for row in store.rows():
        print(datetime.fromtimestamp(row["end"]).strftime("%m-%d %H:%M"), row["severity"],
              "" if row["score"] is None else row["score"], row["reason"])


if __name__ == "__main__":
    main()
