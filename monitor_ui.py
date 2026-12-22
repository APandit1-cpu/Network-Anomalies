"""Loopback-only, read-through dashboard. HTML is generated in memory."""
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import secrets
import statistics
from urllib.parse import parse_qs, urlsplit

from behavior import FEATURES

STYLE = """
*{box-sizing:border-box}body{background:#f1f5f3;color:#16362d;margin:0;font:16px/1.55 system-ui}
nav{background:#123a30;color:white;padding:16px 5vw;display:flex;gap:22px;flex-wrap:wrap}
nav a{color:white}main{max-width:1100px;margin:32px auto;padding:0 20px}
h1{font-size:2.2rem;letter-spacing:-.04em}section{background:white;border:1px solid #d8e3dd;
border-radius:12px;margin:16px 0;padding:18px;overflow:auto}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:.5rem;border-bottom:1px solid #d8e3dd}
.badge{border-radius:6px;padding:3px 7px;color:#223022;background:#e3e8e6}
.Normal{background:#beeacc}.Low{background:#ffea92}.Moderate{background:#ffbf86}
.High{background:#ffadac}.Critical{background:#9f2034;color:white}button,select{padding:6px}
a{color:#165b44}svg{max-width:100%;height:auto}figure{margin:12px 0}small{color:#485e54}
"""


def stamp(epoch):
    return datetime.fromtimestamp(epoch, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def badge(row):
    level = escape(row["severity"])
    score = row["score"]
    return f'<span class="badge {level}">{level} {score if score is not None else ""}</span>'


def chart(rows, title, field):
    points = [(r["end"], field(r)) for r in rows if field(r) is not None]
    if not points:
        return ""
    start, end = points[0][0], points[-1][0]
    maximum = max(1, max(y for _, y in points))
    coords = [(12+456*(t-start)/max(1,end-start), 78-66*y/maximum) for t,y in points]
    line = " ".join(f"{x:.2f},{y:.2f}" for x,y in coords)
    x,y = coords[-1]
    return f"""<figure><figcaption>{title} · peak {maximum:,}</figcaption>
    <svg viewBox="0 0 480 90" width="480" role="img" aria-label="{title} over time">
    <path d="M12 78H468" stroke="#c2cfc7"/><polyline fill="none" stroke="#217653"
    stroke-width="2" points="{line}"/><circle cx="{x}" cy="{y}" r="3" fill="#217653"/></svg>
    <br><small>{stamp(start)} to {stamp(end)}</small></figure>"""


def topology(rows):
    counts = {}
    for r in rows:
        for peer in r["peers"]:
            counts[peer] = counts.get(peer, 0)+1
    if not counts:
        return "<p>No private-address peer observed in the retained windows.</p>"
    # Limit the drawing and provide counts to keep high-fan-out graphs readable.
    ordered = sorted(counts, key=counts.get, reverse=True)
    peers = ordered[:20]
    height = 36*len(peers)+12
    lines = []
    for i, peer in enumerate(peers):
        y = 24+36*i
        lines.append(f'<line x1="105" y1="{height/2}" x2="190" y2="{y}" stroke="#8eae9d"/>'
                     f'<circle cx="190" cy="{y}" r="4" fill="#217653"/>'
                     f'<text x="200" y="{y+4}" font-size="12">{escape(peer)} · {counts[peer]} windows</text>')
    return (f'<p>{len(ordered)} private-address peers observed. Showing up to 20.</p>'
            f'<svg viewBox="0 0 470 {height}" width="470" role="img" aria-label="Mac and observed peers">'
            f'<text x="8" y="{height/2+4}">This Mac</text>{"".join(lines)}</svg>')


def device_page(rows):
    if not rows:
        return "<h1>Device profile</h1><p>No retained observations.</p>"
    last = rows[-1]
    base = [r for r in rows if r["score"] is None or r.get("review")=="Legitimate"][-288:]
    content = (f'<h1>Mac · {escape(last["device"])}</h1><section>Local IP at last window · '
               f'{escape(last["local_ip"] or "unavailable")}<br>First observed in retained history · '
               f'{stamp(rows[0]["end"]-rows[0]["seconds"])}<br>Last seen · {stamp(last["end"])}</section>')
    if base:
        content += '<section><h2>Baseline medians per window</h2>'+ " · ".join(
            f'{statistics.median(r["values"][i] for r in base):,.0f} {label}'
            for i,label in enumerate(FEATURES))+'</section>'
    content += '<section><h2>Traffic history</h2>'
    for i, title in enumerate(FEATURES):
        content += chart(rows, title.capitalize(), lambda r: r["values"][i])
    return (content + chart(rows, "Anomaly score (0–100)", lambda r: r["score"]) +
            '</section><section><h2>Observed relationships</h2>'+topology(rows)+'</section>')


def events(rows, token):
    alerts = [r for r in rows if (r["score"] or 0)>=40]
    fp = sum(r.get("review")=="Legitimate" for r in alerts)
    page = f'<h1>Security events</h1><p>{len(alerts)} alerts · {fp} marked legitimate (false positives)</p>'
    for r in reversed(alerts):
        page += f"""<section>{badge(r)} · {stamp(r['end'])}<p>{escape(r['reason'])}</p>
        <p>{escape(r['status'])} · {escape(r['review'])}</p><form action="/review" method="post">
        <input type="hidden" name="token" value="{token}"><input type="hidden" name="id" value="{r['id']}">
        <label>Update <select name="action"><option>Legitimate</option><option>Suspicious</option>
        <option>Resolved</option><option>Ongoing</option></select></label> <button>Save review</button></form></section>"""
    return page


def overview(rows):
    page = '<h1>Local traffic monitor</h1><p>Five-minute observation windows · review threshold 40/100</p>'
    if not rows:
        return page+'<section>Waiting for the first completed window. Scoring begins after 12 baseline windows.</section>'
    last = rows[-1]
    page += (f'<section><a href="/device/{last["device"]}">Mac · {last["device"]}</a> · '
             f'{badge(last)} · last observed {stamp(last["end"])}</section>')
    page += '<section><h2>Window history</h2><table><tr><th>Window end</th><th>Priority</th><th>Explanation</th></tr>'
    for r in reversed(rows):
        parts = " · ".join(f"{k} {v}" for k,v in r.get("parts", {}).items() if k!="Ensemble")
        page += (f'<tr><td>{stamp(r["end"])}</td><td>{badge(r)}</td>'
                 f'<td>{escape(r["reason"])}<br><small>{escape(parts)}</small></td></tr>')
    return page+'</table></section>'


def server(store, port):
    token = secrets.token_urlsafe(32)
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def valid_host(self):
            return self.headers.get("Host") in (f"127.0.0.1:{self.server.server_port}",
                                                f"localhost:{self.server.server_port}")

        def do_GET(self):
            if not self.valid_host():
                return self.send_error(403)
            rows = store.rows()
            path = urlsplit(self.path).path
            if path == "/":
                page = overview(rows)
            elif path == "/events":
                page = events(rows, token)
            elif path.startswith("/device/") and any(r["device"] == path[8:] for r in rows):
                page = device_page([r for r in rows if r["device"]==path[8:]])
            elif path == "/privacy":
                page = """<h1>Privacy and data controls</h1><section>The collector reads numeric socket counters in
                memory. It stores five-minute totals, a local IP, pseudonymous device and private-peer IDs,
                timestamps, scores and reviews in an encrypted local store. It collects no packet contents,
                domains, browsing history, passwords or MAC addresses. Monitoring requires authorization.
                Windows expire after 30 days during operation and on restart. Stop collection to end new observations.
                Run <code>monitor.py delete</code> with the same interpreter to erase managed records.
                Previous CSV exports require separate deletion.</section>"""
            else:
                return self.send_error(404)
            body = (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
                    f'content="width=device-width,initial-scale=1"><title>Local network monitor</title>'
                    f'<style>{STYLE}</style><nav><a href="/">Overview</a><a href="/events">Security events</a>'
                    f'<a href="/privacy">Privacy</a></nav><main>{page}</main></html>').encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if path == "/" or path.startswith("/device/"):
                self.send_header("Refresh", "60")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if not self.valid_host() or self.path != "/review":
                return self.send_error(403)
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 2048:
                    return self.send_error(400)
                fields = parse_qs(self.rfile.read(size).decode())
                if not secrets.compare_digest(fields["token"][0], token):
                    return self.send_error(403)
                store.review(int(fields["id"][0]), fields["action"][0])
            except (ValueError, KeyError, TypeError):
                return self.send_error(400)
            self.send_response(303)
            self.send_header("Location", "/events")
            self.end_headers()
    return HTTPServer(("127.0.0.1", port), Handler)
