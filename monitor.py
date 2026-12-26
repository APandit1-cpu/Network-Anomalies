"""Private macOS behavioral monitor. Capture starts only with the collect command."""
import argparse
from collections import Counter
import csv
import fcntl
from io import StringIO
import ipaddress
import os
from pathlib import Path
import subprocess
import threading
import time

from behavior import BehaviorModel, MIN_HISTORY
from private_store import Store

DEFAULT_ROOT = Path.home() / "Library/Application Support/NetworkAnomaly"
INTERVAL = 10
WINDOW = 300


def endpoint(text, ipv6):
    host, sep, port = text.rpartition("." if ipv6 else ":")
    if not sep or not port.isdigit():
        return None
    try:
        return str(ipaddress.ip_address(host.strip("[]").split("%")[0]))
    except ValueError:
        return None


def parse_snapshot(text):
    rows = csv.DictReader(StringIO(text))
    if not rows.fieldnames or rows.fieldnames[0] != "" or not {"interface", "bytes_in", "bytes_out"}.issubset(rows.fieldnames):
        raise ValueError("Unexpected nettop columns")
    rows.fieldnames[0] = "socket"  # nettop also emits an unnamed trailing column.
    sockets = {}
    for row in rows:
        name = row["socket"].strip()
        proto, _, pair = name.partition(" ")
        if proto not in ("tcp4", "udp4", "tcp6", "udp6") or row["interface"] in ("", "lo0"):
            continue
        left, sep, right = pair.strip().partition("<->")
        ipv6 = proto.endswith("6")
        local, remote = endpoint(left, ipv6), endpoint(right, ipv6)
        if not sep or not local or not remote:
            continue
        if not row["bytes_in"].isdigit() or not row["bytes_out"].isdigit():
            continue
        sockets[(proto, left, right, row["interface"])] = (
            int(row["bytes_out"]), int(row["bytes_in"]), local, remote)
    return sockets


def sample():
    cmd = ["nettop", "-n", "-x", "-L", "1", "-J", "interface,state,bytes_in,bytes_out"]
    return parse_snapshot(subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=20).stdout)


def accumulate(previous, current, values, ips, peers, alias):
    for key, (up, down, local, remote) in current.items():
        old = previous.get(key)
        if old is None:
            values[0] += 1
        values[1] += max(0, up - (old[0] if old else 0))
        values[2] += max(0, down - (old[1] if old else 0))
        ips[local] += 1
        if ipaddress.ip_address(remote).is_private and not ipaddress.ip_address(remote).is_multicast:
            peers.add(alias("peer:"+remote))


def assess(store, record, end):
    store.prune()
    history = [r["values"] for r in store.rows() if r["device"] == record["device"]
               and (r["score"] is None or r.get("review") == "Legitimate")]
    if len(history) >= MIN_HISTORY:
        record.update(BehaviorModel(history[-288:]).score([record["values"]])[0])
        if record["score"] >= 40:
            record.update(status="Ongoing", review="Unreviewed")
    else:
        record.update(score=None, severity="Learning", reason=f"Baseline window {len(history)+1}/{MIN_HISTORY}")
    store.add(end, record)


def collect(root, stop):
    store = Store(root)
    with (root / "collector.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        previous = sample()
        start = time.monotonic()
        last = start
        values, ips, peers = [0, 0, 0], Counter(), set()
        while not stop.wait(INTERVAL):
            current = sample()
            tick = time.monotonic()
            if tick-last > 3*INTERVAL:
                # Discard an incomplete observation after sleep or a sampling gap.
                start, values, ips, peers = tick, [0, 0, 0], Counter(), set()
            else:
                accumulate(previous, current, values, ips, peers, store.alias)
                if tick-start >= WINDOW:
                    elapsed = tick-start
                    record = dict(device=store.alias("this-mac"), kind="Mac", values=values,
                                  local_ip=ips.most_common(1)[0][0] if ips else None,
                                  peers=sorted(peers), seconds=round(elapsed))
                    assess(store, record, int(time.time()))
                    print(f"Window saved · {record['severity']}", flush=True)
                    start, values, ips, peers = tick, [0, 0, 0], Counter(), set()
            previous, last = current, tick


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("command", choices=["collect", "view", "delete"])
    p.add_argument("--store", type=Path, default=DEFAULT_ROOT)
    p.add_argument("--port", type=int, default=8765)
    p.add_argument("--authorized", action="store_true", help="confirm authorization to monitor this Mac")
    p.add_argument("--open", action="store_true", help="open the dashboard in Google Chrome on this Mac")
    args = p.parse_args()
    if args.command == "collect" and not args.authorized:
        p.error("Confirm authorization with --authorized")
    os.umask(0o077)
    store = Store(args.store)
    if args.command == "delete":
        store.clear()
        print("Deleted all managed observations and reviews.")
        return
    from monitor_ui import server
    http = server(store, args.port)
    stop = threading.Event()
    errors = []
    def worker():
        try:
            collect(args.store, stop)
        except Exception as exc:
            errors.append(exc)
            stop.set()
    thread = None
    if args.command == "collect":
        thread = threading.Thread(target=worker, daemon=True)
        thread.start()
    url = f"http://127.0.0.1:{http.server_port}"
    print(f"Local dashboard: {url}", flush=True)
    if args.open:
        subprocess.run(["/usr/bin/open", "-a", "Google Chrome", url], check=False)
    http.timeout = 1
    try:
        next_prune = 0
        while not stop.is_set():
            if time.monotonic() >= next_prune:
                store.prune()
                next_prune = time.monotonic()+60
            http.handle_request()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        http.server_close()
        if thread:
            thread.join(21)
    if errors:
        p.exit(1, f"Collector stopped: {errors[0]}\n")


if __name__ == "__main__":
    main()
