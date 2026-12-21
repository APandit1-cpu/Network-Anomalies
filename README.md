# Network anomaly detector

Learn each device's usual traffic from a historical CSV, then flag changes in a separate observation period. The detector runs offline using Python 3.8+ and its standard library. All example records are synthetic.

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
