"""Replay public IoT-23 benign logs with controlled, explicitly injected anomalies."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import resource
import sys
import time

import numpy as np
from sklearn.metrics import confusion_matrix

from behavior import ALGORITHMS, BehaviorModel, FEATURES


def load(path, device):
    windows = defaultdict(lambda: [0, 0, 0])
    fields = []
    for line in path.open():
        if line.startswith("#fields"):
            fields = line.split()[1:]
        elif not line.startswith("#"):
            row = dict(zip(fields, line.split()))
            if row["id.orig_h"] != device or row["proto"] not in ("tcp", "udp"):
                continue
            if not all(row[k].isdigit() for k in ("orig_ip_bytes", "resp_ip_bytes")):
                continue
            w = windows[int(float(row["ts"])) // 300]
            for i, value in enumerate((1, int(row["orig_ip_bytes"]), int(row["resp_ip_bytes"]))):
                w[i] += value
    return np.array([windows[k] for k in sorted(windows)])


def measure(actual, flags):
    tn, fp, fn, tp = confusion_matrix(actual, flags, labels=[0, 1]).ravel()
    def ratio(a, b):
        return round(float(a / b), 3) if b else None
    return dict(precision=ratio(tp, tp+fp), recall=ratio(tp, tp+fn),
                f1=ratio(2*tp, 2*tp+fp+fn), false_positive_rate=ratio(fp, tn+fp),
                accuracy=ratio(tp+tn, len(flags)), tp=int(tp), fp=int(fp), tn=int(tn), fn=int(fn))


def run(path, ip):
    x = load(path, ip)
    split = len(x)//2
    train, clean = x[:split], x[split:]
    # Seeded workload: add count or volume bursts to copies of held-out windows.
    # Never include injected examples, or their clean counterparts, in training.
    altered = clean.copy()
    for i, row in enumerate(altered):
        feature = i % 3
        row[feature] += int(max(10 if feature == 0 else 16384, np.quantile(train[:, feature], .95)*3))
    test = np.vstack([clean, altered])
    labels = [0]*len(clean) + [1]*len(altered)
    results = {}
    for n in (1, 2, 3):
        cpu = time.process_time()
        start = time.perf_counter()
        model = BehaviorModel(train[:, :n], FEATURES[:n])
        scores = model.score(test[:, :n])
        elapsed = time.perf_counter()-start
        metrics = {name: measure(labels, [r["parts"][name]>=40 for r in scores]) for name in ALGORITHMS}
        # Measure one-window inference, matching the live path.
        latency = []
        for row in clean[:12, :n]:
            tick = time.perf_counter()
            model.score([row])
            latency.append((time.perf_counter()-tick)*1000)
        # Simulated event onset within each altered five-minute window; the
        # collector emits its decision only after the window closes.
        offsets = np.random.default_rng(42).uniform(0, 300, len(altered))
        for name in ALGORITHMS:
            detected = [r["parts"][name] >= 40 for r in scores[len(clean):]]
            delays = 300 - offsets[detected] + np.median(latency)/1000
            metrics[name]["median_simulated_detection_seconds"] = round(float(np.median(delays)), 2) if len(delays) else None
        results[n] = dict(metrics=metrics, fit_and_batch_seconds=round(elapsed, 4),
                          median_scoring_ms=round(float(np.median(latency)), 2),
                          cpu_seconds=round(time.process_time()-cpu, 4))
    scaling = {}
    for devices in (1, 4, 16):
        start = time.perf_counter()
        for _ in range(devices):
            BehaviorModel(train).score(clean[:1])
        scaling[devices] = round(time.perf_counter()-start, 4)
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return dict(training_windows=len(train), heldout_benign=len(clean), injected=len(altered),
                features=list(FEATURES), by_feature_count=results, simulated_device_fit_score_seconds=scaling,
                process_peak_mib=round(peak/(1024**2 if sys.platform=="darwin" else 1024), 2))


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("log", type=Path)
    p.add_argument("device_ip")
    a = p.parse_args()
    print(json.dumps(run(a.log, a.device_ip), indent=2))
