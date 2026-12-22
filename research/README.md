# First benchmark

The published JSON files record a chronological replay of the IoT-23 benign Philips Hue and Amazon Echo captures. Each device has its own model. The first half of active five-minute windows is the baseline. The untouched second half supplies negative examples. Copies of those held-out windows receive a deterministic burst in one of three features and supply positive examples. The test set therefore has an artificial 50% anomaly rate. Precision will vary with anomaly prevalence.

| Capture | Training windows | Clean test windows | Injected test windows | Ensemble precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|---:|---:|---:|
| Hue | 73 | 74 | 74 | .851 | 1.000 | .919 | .176 |
| Echo | 30 | 31 | 31 | .861 | 1.000 | .925 | .161 |

Each JSON report includes separate metrics and confusion counts for statistical deviation, Isolation Forest, LOF and the weighted ensemble. The feature comparison repeats the experiment with connection count alone, then count and upload, then all three features. The resource measurements include wall and process CPU time, process-wide peak resident memory, per-window inference latency and a sequential simulation of fitting and scoring 1, 4 and 16 profiles. These scaling results reuse one device trace and measure engine cost only.

Detection delay estimates assume a seeded uniform event time inside each injected window, followed by scoring at window close. They exclude fitting, collector delays and missed events. The reports give the median delay among detected bursts and the false negative count separately. Public connection logs provide complete flow records and per-flow IP bytes; live nettop sampling estimates socket starts and byte deltas. This experiment checks the engine and quantifies benign false alerts. Its metrics do not establish live Mac accuracy or real attack detection. Measure those separately with reviewed local windows.

## Reproduce

Use the local monitor environment from the project README. Download the public benign logs from the [Hue capture](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-4-1/bro/conn.log.labeled) and [Echo capture](https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/CTU-Honeypot-Capture-5-1/bro/conn.log.labeled). Supply each capture's documented device address.

```sh
.venv/bin/python benchmark.py hue.log 192.168.1.132
.venv/bin/python benchmark.py echo.log 192.168.2.3
```

The random seed is 42. Timing measurements depend on the host. Results here used scikit-learn 1.6.1. [Data and capture descriptions](https://www.stratosphereips.org/datasets-iot23)
