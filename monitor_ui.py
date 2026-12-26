"""Loopback-only, read-through dashboard. HTML is generated in memory."""
from datetime import datetime, timezone
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import secrets
import statistics
from urllib.parse import parse_qs, urlsplit

from behavior import FEATURES

STYLE = """
*{box-sizing:border-box}html{color-scheme:dark}body{background:#080f20;color:#e8f1ff;margin:0;font:16px/1.55 system-ui}
nav{background:#101b32;border-bottom:1px solid #283958;padding:16px max(20px,calc((100% - 1060px)/2));display:flex;gap:8px;flex-wrap:wrap}
nav a{padding:8px 17px;border-radius:999px;background:#162740;color:#cadff8;border:1px solid #334967;text-decoration:none;font-weight:600}
nav a:hover,button:hover{border-color:#94d6ff}nav a[aria-current=page]{background:#a2dcff;color:#091a2e;border-color:#a2dcff}
:focus-visible{outline:3px solid #a2dcff;outline-offset:3px}main{max-width:1100px;margin:36px auto;padding:0 20px}
h1{font-size:clamp(2rem,5vw,3rem);letter-spacing:-.05em;margin-bottom:8px}section{background:#111e35;border:1px solid #2a3c58;
border-radius:16px;margin:16px 0;padding:20px;overflow:auto}table{border-collapse:collapse;width:100%}
td,th{text-align:left;padding:.65rem;border-bottom:1px solid #30405a}p,figcaption{color:#c2d2e8}
.badge{border-radius:6px;padding:3px 7px;color:#223022;background:#e3e8e6}
.Normal{background:#beeacc}.Low{background:#ffea92}.Moderate{background:#ffbf86}
.High{background:#ffadac}.Critical{background:#9f2034;color:white}button,select{padding:6px}
a{color:#9cdaff}button,select{background:#192c48;color:#e8f1ff;border:1px solid #435c7e;border-radius:8px}svg text{fill:#deebff}.map{min-width:520px;background:radial-gradient(ellipse at center,#182e4b,#0c182c);border-radius:12px}svg{max-width:100%;height:auto}figure{margin:12px 0}small{color:#aec0d6}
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
    <path d="M12 78H468" stroke="#395374"/><polyline fill="none" stroke="#8dd4ff"
    stroke-width="2" points="{line}"/><circle cx="{x}" cy="{y}" r="3" fill="#8dd4ff"/></svg>
    <br><small>{stamp(start)} to {stamp(end)}</small></figure>"""


def topology(rows):
    peers = {}
    for row in rows:
        for peer in row["peers"]:
            summary = peers.setdefault(peer, {"count": 0, "peak": None})
            summary["count"] += 1
            if (row["score"] or 0) >= 40:
                peak = summary["peak"]
                if peak is None or row["score"] >= peak["score"]:
                    summary["peak"] = row
    if not peers:
        return "<p>No private peer connections in the retained windows yet.</p>"
    ordered = sorted(peers, key=lambda p: ((peers[p]["peak"] or {}).get("score", 0), peers[p]["count"]), reverse=True)
    shown = ordered[:20]
    height = max(220, ((len(shown)+1)//2)*74 + 32)
    mid = height/2
    colors = {"Low":"#ffea92", "Moderate":"#ffbf86", "High":"#ffadac", "Critical":"#f15e78"}
    edges, nodes = [], []
    for i, peer in enumerate(shown):
        left = i%2 == 0
        x = 94 if left else 590
        slots = (len(shown) + int(left))//2
        y = mid + (i//2 - (slots-1)/2)*74
        peak = peers[peer]["peak"]
        color = colors[peak["severity"]] if peak else "#8dd4ff"
        dash = ' stroke-dasharray="6 4"' if peak else ""
        edges.append(f'<line x1="342" y1="{mid}" x2="{x}" y2="{y}" stroke="{color}"{dash}/>')
        label = escape(peer)
        subtitle = f'{peak["severity"]} · {peak["score"]}/100' if peak else f'{peers[peer]["count"]} windows'
        node = (f'<rect x="{x-85}" y="{y-24}" width="170" height="48" rx="14" fill="#132640" stroke="{color}"/>'
                f'<text x="{x}" y="{y-2}" font-size="13">{label}</text>'
                f'<text x="{x}" y="{y+15}" font-size="12">{subtitle}</text>')
        if peak:
            node = f'<a href="/events#event-{peak["id"]}"><title>Open highest-scoring window for {label}</title>{node}</a>'
        nodes.append(node)
    return (f'<p>{len(peers)} private peers observed. Dashed links mark peers seen during a flagged Mac window. '
            'Select a highlighted peer to inspect its highest-scoring event.</p>'
            f'<svg class="map" viewBox="0 0 684 {height}" width="100%" text-anchor="middle" '
            f'role="group" aria-label="Observed Mac connections">{"".join(edges)}'
            f'<circle cx="342" cy="{mid}" r="42" fill="#193859" stroke="#a2dcff"/>'
            f'<text x="342" y="{mid+5}">This Mac</text>{"".join(nodes)}</svg>'
            f'<small>Showing {len(shown)} of {len(peers)} peers.</small>')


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
        page += f"""<section id="event-{r['id']}">{badge(r)} · {stamp(r['end'])}<p>{escape(r['reason'])}</p>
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
            elif path == "/topology":
                page = "<h1>Network topology</h1><section>"+topology(rows)+"</section>"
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
            nav = []
            for href, label in [("/", "Overview"), ("/events", "Security events"), ("/topology", "Topology"), ("/privacy", "Privacy")]:
                active = ' aria-current="page"' if href == path or (href == "/" and path.startswith("/device/")) else ""
                nav.append(f'<a href="{href}"{active}>{label}</a>')
            body = (f'<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" '
                    f'content="width=device-width,initial-scale=1"><title>Local network monitor</title>'
                    f'<style>{STYLE}</style><nav aria-label="Main navigation">{"".join(nav)}</nav><main>{page}</main></html>').encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            if path in ("/", "/topology") or path.startswith("/device/"):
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
