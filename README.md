# Network anomaly detector

Learn each device's usual traffic from a historical CSV, then flag changes in a separate observation period. The detector runs offline using Python 3.8+ and its standard library. All records in `examples/` are synthetic. A separate [Mac monitor](#private-mac-monitor) applies machine-learning models to your own Mac's traffic.

## Run the program and see the web dashboard

You need macOS, Python 3.8+ and Google Chrome (for `--open`; otherwise open the printed address in any browser). Run every command from the project folder.

### 1. Install once

```sh
cd ~/Desktop/NetworkAnomaly   # or wherever you cloned the project
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements-monitor.txt
```

### 2. Collect data and open the dashboard

There is no separate training command. The monitor trains itself: the first 12 five-minute windows become your baseline, and every later window is scored against it.

```sh
.venv/bin/python monitor.py collect --authorized --open
```

The dashboard is at http://127.0.0.1:8765. Keep the Mac awake and the terminal open, and use your Mac as you normally would while it learns. The first score appears after about 65 minutes. Press Control-C to stop. Only monitor a Mac you are authorized to monitor.

To see saved history without collecting:

```sh
.venv/bin/python monitor.py view --open
```

A new installation has an empty dashboard until it has collected data.

### Alternative: train from saved snapshots

This takes one snapshot every five minutes. You need at least 14 (about 65 minutes) to get one score, because 14 snapshots make 13 windows and the first 12 are the baseline.

```sh
mkdir -p local-captures
for i in {1..14}; do
  file="local-captures/sockets-$(date +%Y%m%d-%H%M%S).csv"
  nettop -n -x -L 1 -J interface,state,bytes_in,bytes_out > "$file" || break
  echo "Saved $file"
  if (( i < 14 )); then sleep 300; fi
done

.venv/bin/python import_captures.py
.venv/bin/python monitor.py view --store "$HOME/Library/Application Support/NetworkAnomaly/imported" --open
```

Snapshots miss connections that open and close between them, so do not compare these windows with live collection. Windows older than 30 days are deleted.

### Demo dashboard with sample data

No installation or waiting needed:

```sh
python3 dashboard.py
open public/index.html
```

## Private Mac monitor

See [Run the program](#run-the-program-and-see-the-web-dashboard) for setup. The Render site serves only the static demo.

### What the monitor measures

The monitor samples connected TCP/UDP sockets about every ten seconds. It groups newly observed socket tuples, uploaded bytes and downloaded bytes into approximately five-minute windows. A socket already open at startup contributes subsequent byte-counter changes. The first 12 complete windows form the initial reference period. Expect the first scored window after approximately 65 minutes. Choose a period of ordinary use, and collect multiple days to see how the scores behave. Sleep or a sampling gap over 30 seconds discards the partial window.

Short connections between polls can be missed. The monitor omits listening sockets, wildcard endpoints and loopback interfaces. Running applications, background services and VPN interfaces can affect what is visible. Totals describe observed sockets on this Mac. The topology shows links to private-address peers seen by this Mac. A pseudonym tracks a peer address within this installation and can change if that peer changes addresses.

### Scores and feedback

Each device profile uses the initial baseline plus windows explicitly reviewed as legitimate, up to the latest 288 retained reference windows. The detector fits a robust median-deviation model, Isolation Forest, and novelty-mode Local Outlier Factor. The ensemble weights their 0–100 component scores at 45%, 30% and 25%. These are heuristic review priorities. Low starts at 40, Moderate at 55, High at 70 and Critical at 85. See the component scores and largest scaled feature difference on Overview. The median explanation summarizes the statistical evidence; it does not attribute an individual tree or neighbor decision.

Select the Mac on Overview for its latest observed local IP, first and last retained observation, typical volumes, traffic and score history, and peer relationships. The Security events page records timestamps and review decisions. Marking a window legitimate includes it in future baseline fitting and increments the reviewed false-positive count. Marking it suspicious excludes it. Reviewers set ongoing or resolved independently. A high score alone cannot confirm a threat.

### Privacy, retention and deletion

The collector runs locally on request, reads numeric socket metadata in memory, and stores window aggregates. It never requests packet payloads, domain names, MAC addresses, messages or credentials. It keeps a local IP for the device detail view and keyed pseudonyms for private peers. The dashboard binds to loopback and generates its pages in memory. The store uses Fernet authenticated encryption for observation contents and review decisions. SQLite window times remain visible. The key sits in an owner-only local directory alongside the store, so access to the user's account or an unprotected backup can expose both. The default directory is `~/Library/Application Support/NetworkAnomaly`.

The monitor deletes windows older than 30 days on startup and during operation. If the Mac is off or the program is closed, deletion resumes when it starts. To erase all managed windows, profiles and reviews, stop the collector and run `.venv/bin/python monitor.py delete`. The installation key remains for stable pseudonyms. Previously exported files in `local-captures/` and manually generated HTML/CSV reports are separate plaintext artifacts. Delete unwanted exports in Finder. The repository excludes the private capture directory. Keep private exports out of `public/`.

### Research baseline

[Benchmark procedure and measured results](research/README.md)

## Compare with the IoT-23 public dataset

`compare_iot23.py` adds labeled malware traffic from IoT-23 on top of your saved snapshots and reports how often the detector notices. It needs more than 12 windows (at least 14 snapshots). The logs are not included in this repository. Download each scenario's `conn.log.labeled` from the [IoT-23 page](https://www.stratosphereips.org/datasets-iot23) into `data/iot23/<scenario name>/`. For example:

```sh
name=CTU-IoT-Malware-Capture-34-1
mkdir -p "data/iot23/$name"
curl -o "data/iot23/$name/conn.log.labeled" \
  "https://mcfp.felk.cvut.cz/publicDatasets/IoT-23-Dataset/IndividualScenarios/$name/bro/conn.log.labeled"
.venv/bin/python compare_iot23.py
```

Some logs are several gigabytes, so check the size before downloading.

## Try the sample

From the project directory, run

```sh
python3 detector.py train examples/training.csv baseline.json
python3 detector.py score examples/evaluation.csv baseline.json
```

The sample contains four active windows. The first matches the baseline. The next three show a burst in connections and bytes, a previously unseen service, and a new device. Each flagged device window produces one JSON object on standard output. Redirect the score command's output to a file to save the alerts. The summary goes to standard error.

## Use your own metadata

Supply one row per connection. Use these column names in both files.

| Column | Meaning | Example |
| --- | --- | --- |
| timestamp | Connection start time in ISO 8601 with timezone | 2026-01-05T09:00:00Z |
| device | Stable identifier of the monitored device | library-pc |
| service | Consistent service label | https |
| bytes | Nonnegative integer total bytes exchanged on the connection | 2200 |

Group records from the same observation source and use consistent sampling across training and evaluation. Select a representative period of normal activity for training. Each training device needs at least eight distinct active five-minute windows. Score a separate, later period. Include complete windows where possible because partial coverage can hide bursts. Training replaces the baseline file. Scoring keeps it fixed so investigators can review changes before retraining.

## How to read an alert

Windows start at five-minute UTC boundaries. For each device the detector learns the observed services and separate upper limits for connection count and total bytes per active window. Each limit equals the median plus the largest of six scaled median absolute deviations (scale factor 1.4826), half the median, and a fixed allowance (three connections or 4,096 bytes). These allowances let quiet devices vary even when most training windows are identical.

A count or byte total strictly above its limit triggers an alert with the measurement and limit. An unfamiliar service triggers an alert listing the service. A new device triggers a separate signal because it has no learned profile.

Alerts identify changes worth reviewing. For example, a scheduled backup might explain a volume spike. This version evaluates active windows only and pools all times of day. Device silence, drops in traffic, and recurring daily schedules are outside its scope. The sample demonstrates behavior. Measuring false alarms requires representative held-out traffic from the intended environment.

## Browser dashboard

Run `python3 dashboard.py`, then open `public/index.html` in Chrome. The self-contained report shows each active device window and lets you filter by severity. Its default data comes from the synthetic examples. To build another snapshot, run

```sh
python3 dashboard.py --training normal.csv --evaluation later.csv
```

Green means normal. Yellow marks a single signal, such as a new service or a threshold crossing. Orange marks an unfamiliar device. Red marks multiple signals or a measurement at least twice its learned limit. These colors indicate review priority. The report updates when rebuilt.

### Render deployment

Push the project to a Git repository. In Render choose **New → Blueprint**, connect that repository and deploy. The included `render.yaml` builds the sample report and publishes the contents of `public/` as a static site. Open the resulting Render URL in Chrome. Only use data suitable for everyone who can access the published site, since the report includes device identifiers, window times and measurements. [Render Blueprint reference](https://render.com/docs/blueprint-spec)

## Citations

Sebastian Garcia, Agustin Parmisano, and Maria Jose Erquiaga. (2020). *IoT-23: A labeled dataset with malicious and benign IoT network traffic* (Version 1.0.0) [Data set]. Zenodo. https://doi.org/10.5281/zenodo.4743746
