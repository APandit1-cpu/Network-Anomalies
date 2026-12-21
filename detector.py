"""Learn device baselines and flag unusual five-minute traffic windows."""

import argparse
import csv
import json
import math
import os
import statistics
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path

WINDOW = 300
MIN_WINDOWS = 8
FIELDS = ("timestamp", "device", "service", "bytes")


def read_windows(path):
    windows = {}
    with path.open(encoding="utf-8-sig", newline="") as source:
        rows = csv.DictReader(source)
        if not rows.fieldnames or not set(FIELDS).issubset(rows.fieldnames):
            raise ValueError(f"{path}: expected CSV columns {', '.join(FIELDS)}")
        for row in rows:
            try:
                stamp = datetime.fromisoformat(row["timestamp"].strip().replace("Z", "+00:00"))
                device = row["device"].strip()
                service = row["service"].strip().lower()
                size = int(row["bytes"])
                if stamp.utcoffset() is None or not device or not service or size < 0:
                    raise ValueError("expected timezone, device, service and nonnegative bytes")
            except (ValueError, TypeError, AttributeError) as error:
                raise ValueError(f"{path}, line {rows.line_num}: {error}") from error
            start = math.floor(stamp.timestamp() / WINDOW) * WINDOW
            window = windows.setdefault((device, start), {"bytes": 0, "services": Counter()})
            window["bytes"] += size
            window["services"][service] += 1
    if not windows:
        raise ValueError(f"{path}: no traffic records")
    return windows


def upper_limit(values, floor):
    median = statistics.median(values)
    mad = statistics.median(abs(value - median) for value in values)
    return median + max(6 * 1.4826 * mad, 0.5 * median, floor)


def train(windows):
    devices = defaultdict(list)
    for (device, _), window in windows.items():
        devices[device].append(window)
    profiles = {}
    for device, samples in devices.items():
        if len(samples) < MIN_WINDOWS:
            raise ValueError(f"{device}: need {MIN_WINDOWS} active training windows, got {len(samples)}")
        profiles[device] = {
            "windows": len(samples),
            "connections_limit": upper_limit([sum(w["services"].values()) for w in samples], 3),
            "bytes_limit": upper_limit([w["bytes"] for w in samples], 4096),
            "services": sorted(set().union(*(w["services"] for w in samples))),
        }
    return {"version": 1, "window_seconds": WINDOW, "devices": profiles}


def assessments(windows, model):
    if model["version"] != 1 or model["window_seconds"] != WINDOW:
        raise ValueError("incompatible baseline format")
    for (device, start), window in sorted(windows.items(), key=lambda item: item[0][::-1]):
        profile = model["devices"].get(device)
        connections = sum(window["services"].values())
        reasons = []
        if profile is None:
            reasons.append({"signal": "new_device"})
        else:
            for name, value in [("connections", connections), ("bytes", window["bytes"])]:
                limit = profile[name + "_limit"]
                if value > limit:
                    reasons.append({"signal": "high_" + name, "observed": value, "limit": limit})
            unseen = sorted(set(window["services"]).difference(profile["services"]))
            if unseen:
                reasons.append({"signal": "new_service", "services": unseen})
        yield {"window_start": datetime.fromtimestamp(start, timezone.utc).isoformat(),
               "device": device, "connections": connections, "bytes": window["bytes"],
               "reasons": reasons}


def alerts(windows, model):
    return (row for row in assessments(windows, model) if row["reasons"])


def save_model(path, model):
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as output:
        temporary = Path(output.name)
    try:
        temporary.write_text(json.dumps(model, indent=2) + "\n", encoding="utf-8")
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("train", "score"):
        sub = commands.add_parser(command)
        sub.add_argument("traffic", type=Path, help="CSV of connection metadata")
        sub.add_argument("baseline", type=Path, help="baseline JSON file")
    args = parser.parse_args()
    try:
        windows = read_windows(args.traffic)
        if args.command == "train":
            if args.traffic.resolve() == args.baseline.resolve():
                raise ValueError("choose distinct traffic and baseline paths")
            model = train(windows)
            save_model(args.baseline, model)
            print(f"Learned profiles for {len(model['devices'])} device(s).", file=sys.stderr)
        else:
            model = json.loads(args.baseline.read_text(encoding="utf-8"))
            count = 0
            for alert in alerts(windows, model):
                print(json.dumps(alert))
                count += 1
            print(f"{count} flagged of {len(windows)} active device windows.", file=sys.stderr)
    except (OSError, ValueError, KeyError, TypeError, csv.Error, OverflowError, AttributeError) as error:
        parser.exit(1, f"Error: {error}\n")


if __name__ == "__main__":
    main()
