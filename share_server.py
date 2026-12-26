"""Receive consented volunteer summaries. Only the owner's token can read them."""
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time

MAX_BODY = 256 * 1024
MAX_WINDOWS = 2016  # one week of five-minute windows
MAX_SUBMISSIONS = 1000
RETENTION = 180 * 86400
FIELDS = {"index", "new_sockets", "upload_bytes", "download_bytes"}


def validate(body):
    """Return the storable record. Reject anything SHARING.md does not list."""
    if not isinstance(body, dict) or set(body) - {"consent", "adult_or_guardian", "region", "data"}:
        raise ValueError("unexpected fields")
    if body.get("consent") is not True or body.get("adult_or_guardian") is not True:
        raise ValueError("consent required")
    region = body.get("region", "")
    if not isinstance(region, str) or not re.fullmatch(r"[A-Za-z ,.'-]{0,40}", region):
        raise ValueError("invalid region")
    data = body.get("data")
    if not isinstance(data, dict) or set(data) != {"version", "contributor", "method", "windows"}:
        raise ValueError("unexpected data fields")
    if (data["version"] != 1 or data["method"] not in ("snapshot", "live")
            or not isinstance(data["contributor"], str)
            or not re.fullmatch(r"[0-9a-f]{16}", data["contributor"])):
        raise ValueError("invalid header")
    windows = data["windows"]
    if not isinstance(windows, list) or not 0 < len(windows) <= MAX_WINDOWS:
        raise ValueError("invalid window count")
    for window in windows:
        if not isinstance(window, dict) or set(window) != FIELDS:
            raise ValueError("unexpected window fields")
        if not all(type(v) is int and 0 <= v < 10**15 for v in window.values()):
            raise ValueError("invalid window value")
    return {"region": region.strip(), "data": data}


class Submissions:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.run("CREATE TABLE IF NOT EXISTS submissions (code TEXT PRIMARY KEY, day INTEGER, data TEXT)")

    def run(self, sql, args=()):
        db = sqlite3.connect(self.path, timeout=10)
        try:
            with db:
                db.execute("PRAGMA secure_delete=ON")
                cursor = db.execute(sql, args)
                return cursor.fetchall(), cursor.rowcount
        finally:
            db.close()

    def prune(self):
        self.run("DELETE FROM submissions WHERE day <= ?", (int(time.time())-RETENTION,))

    def add(self, record):
        self.prune()
        if self.run("SELECT COUNT(*) FROM submissions")[0][0][0] >= MAX_SUBMISSIONS:
            raise OverflowError
        code = secrets.token_urlsafe(24)
        day = int(time.time()) // 86400 * 86400
        self.run("INSERT INTO submissions VALUES(?,?,?)", (digest(code), day, json.dumps(record)))
        return code

    def delete(self, code):
        return self.run("DELETE FROM submissions WHERE code = ?", (digest(code),))[1] > 0

    def all(self):
        self.prune()
        return [json.loads(row[0]) for row in self.run("SELECT data FROM submissions")[0]]


def digest(code):
    return hashlib.sha256(code.encode()).hexdigest()


def server(store, token, address):
    if len(token) < 32:
        raise ValueError("OWNER_TOKEN must be at least 32 characters")

    class Handler(BaseHTTPRequestHandler):
        timeout = 20

        def log_message(self, *args):
            pass  # no IP addresses in application logs

        def reply(self, status, body):
            payload = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):
            if self.path != "/export":
                return self.reply(404, {"error": "not found"})
            given = self.headers.get("Authorization", "").encode()
            if not hmac.compare_digest(given, f"Bearer {token}".encode()):
                return self.reply(403, {"error": "forbidden"})
            self.reply(200, {"submissions": store.all()})

        def do_POST(self):
            if self.path not in ("/contribute", "/delete"):
                return self.reply(404, {"error": "not found"})
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= MAX_BODY:
                    return self.reply(413, {"error": "invalid size"})
                body = json.loads(self.rfile.read(size))
                if self.path == "/delete":
                    found = store.delete(str(body["code"]))
                    return self.reply(200 if found else 404, {"deleted": found})
                self.reply(201, {"deletion_code": store.add(validate(body))})
            except OverflowError:
                self.reply(503, {"error": "not accepting submissions"})
            except (ValueError, KeyError, TypeError, RecursionError) as error:
                self.reply(400, {"error": str(error)})

    return ThreadingHTTPServer(address, Handler)


if __name__ == "__main__":
    os.umask(0o077)
    store = Submissions(Path(os.environ.get("DATA_DIR", "local-captures/server")) / "submissions.sqlite")
    server(store, os.environ.get("OWNER_TOKEN", ""),
           (os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "8766")))).serve_forever()
