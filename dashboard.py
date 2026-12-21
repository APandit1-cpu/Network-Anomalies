"""Build a self-contained browser report from the detector's assessments."""
import argparse
from collections import Counter
from html import escape
from pathlib import Path
from string import Template

from detector import assessments, read_windows, train

ROOT = Path(__file__).resolve().parent
LEVELS = ("Normal", "Low", "Moderate", "High")


def severity(reasons):
    if not reasons:
        return "Normal"
    if len(reasons) > 1 or any(r.get("observed", 0) >= 2 * r.get("limit", 1) for r in reasons):
        return "High"
    if reasons[0]["signal"] == "new_device":
        return "Moderate"
    return "Low"


def explain(reason):
    signal = reason["signal"]
    if signal == "new_device":
        return "Device absent from baseline"
    if signal == "new_service":
        return "New service · " + ", ".join(reason["services"])
    unit = "connections" if signal == "high_connections" else "bytes"
    return f"{reason['observed']:,} {unit} exceeded limit of {reason['limit']:,.1f}"


def build(training, evaluation, output):
    model = train(read_windows(training))
    counts = Counter()
    devices = set()
    rows = []
    dates = []
    for record in assessments(read_windows(evaluation), model):
        reasons = record["reasons"]
        level = severity(reasons)
        counts[level] += 1
        devices.add(record["device"])
        stamp = record["window_start"]
        dates.append(stamp[:10])
        note = "<br>".join(escape(explain(r)) for r in reasons) or "Within learned limits"
        rows.append(f"""<tr data-level="{level}"><td><span class="pill {level}">{level}</span></td>
            <td><strong>{escape(record['device'])}</strong><small>{stamp[:10]} · {stamp[11:16]} UTC</small></td>
            <td>{record['connections']:,}</td><td>{record['bytes']:,}</td><td>{note}</td></tr>""")
    cards = "".join(f'<div class="card {level}"><span class="marker"></span>{level}'
                    f'<strong>{counts[level]}</strong></div>' for level in LEVELS)
    values = dict(rows="".join(rows), cards=cards, total=len(rows), devices=len(devices),
                  date=dates[0] if dates[0] == dates[-1] else f"{dates[0]} – {dates[-1]}",
                  source=escape(evaluation.name))
    page = Template((ROOT / "dashboard.html").read_text(encoding="utf-8")).substitute(values)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--training", type=Path, default=ROOT / "examples/training.csv")
    parser.add_argument("--evaluation", type=Path, default=ROOT / "examples/evaluation.csv")
    parser.add_argument("--output", type=Path, default=ROOT / "public/index.html")
    args = parser.parse_args()
    if args.output.resolve() in (args.training.resolve(), args.evaluation.resolve()):
        parser.error("choose an output path separate from the input CSVs")
    build(args.training, args.evaluation, args.output)
