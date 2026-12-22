"""Local encrypted window store. No raw network identifiers in database indexes."""
import base64
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import time

from cryptography.fernet import Fernet

RETENTION = 30 * 86400


class Store:
    def __init__(self, root):
        root = Path(root)
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        key_path = root / "local.key"
        self.db = sqlite3.connect(root / "windows.sqlite", timeout=10)
        self.db.execute("PRAGMA secure_delete=ON")
        self.db.execute("CREATE TABLE IF NOT EXISTS windows (id INTEGER PRIMARY KEY, end INTEGER UNIQUE, data BLOB)")
        # Serialize key initialization with other processes opening this store.
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            if not key_path.exists():
                if self.db.execute("SELECT 1 FROM windows LIMIT 1").fetchone():
                    raise RuntimeError("Missing local encryption key")
                with key_path.open("xb") as f:
                    os.chmod(key_path, 0o600)
                    f.write(Fernet.generate_key())
        key = key_path.read_bytes()
        self.cipher = Fernet(key)
        self.id_key = hmac.digest(base64.urlsafe_b64decode(key), b"local device identifiers", "sha256")
        self.prune()

    def alias(self, label):
        return hmac.new(self.id_key, label.encode(), hashlib.sha256).hexdigest()[:16]

    def prune(self):
        with self.db:
            self.db.execute("DELETE FROM windows WHERE end <= ?", (int(time.time())-RETENTION,))

    def rows(self):
        return [dict(json.loads(self.cipher.decrypt(blob)), id=i, end=end)
                for i, end, blob in self.db.execute("SELECT id,end,data FROM windows ORDER BY end")]

    def add(self, end, record):
        with self.db:
            self.db.execute("INSERT INTO windows(end,data) VALUES(?,?)",
                            (end, self.cipher.encrypt(json.dumps(record).encode())))

    def review(self, ident, action):
        with self.db:
            self.db.execute("BEGIN IMMEDIATE")
            item = self.db.execute("SELECT data FROM windows WHERE id=?", (ident,)).fetchone()
            if not item:
                raise ValueError("Window expired or deleted")
            row = json.loads(self.cipher.decrypt(item[0]))
            if row.get("score", 0) is None or row["score"] < 40:
                raise ValueError("Only alerts can be reviewed")
            if action in ("Legitimate", "Suspicious"):
                row["review"] = action
            elif action in ("Resolved", "Ongoing"):
                row["status"] = action
            else:
                raise ValueError("Unknown review action")
            self.db.execute("UPDATE windows SET data=? WHERE id=?",
                            (self.cipher.encrypt(json.dumps(row).encode()), ident))

    def clear(self):
        with self.db:
            self.db.execute("DELETE FROM windows")
