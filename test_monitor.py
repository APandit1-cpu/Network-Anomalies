import csv
import io
import json
import threading
from urllib.error import HTTPError
from urllib.request import Request, urlopen
import tempfile
import time
import unittest
from unittest.mock import patch
from behavior import BehaviorModel
from collections import Counter
from pathlib import Path

from import_captures import load
from monitor import accumulate, assess, collect, parse_snapshot
from monitor_ui import device_page, events, overview
from private_store import RETENTION, Store
from share_export import export
from share_send import post
from share_server import Submissions, server


def snapshot(rows):
    text = io.StringIO()
    w = csv.writer(text)
    w.writerow(["", "interface", "state", "bytes_in", "bytes_out", ""])
    w.writerows(rows)
    return parse_snapshot(text.getvalue())


class MonitorTests(unittest.TestCase):
    def test_sampling(self):
        a = ["tcp4 192.0.2.2:45000<->192.0.2.3:443", "en0", "Established", 101, 110]
        b = ["udp6 2001:db8::1.54000<->2001:db8::2.53", "en0", "", 7, 3]
        prev = snapshot([a])
        a[3:] = [121, 120]
        curr = snapshot([a, b, ["tcp4 *:88<->*:*", "", "Listen", 1, 2]])
        values = [0, 0, 0]
        accumulate(prev, curr, values, Counter(), set(), lambda _: "alias")
        self.assertEqual(values, [1, 13, 27])

    def test_collector_discards_gap_and_persists_complete_window(self):
        from unittest.mock import Mock
        with tempfile.TemporaryDirectory() as root:
            stop = Mock()
            stop.wait.side_effect = [False]*32 + [True]
            ticks = [0, 10, 100] + list(range(110, 401, 10))
            sock = ("tcp4", "local", "remote", "en0")
            samples = [{sock: (i, 2*i, "192.0.2.2", "192.0.2.3")} for i in range(len(ticks))]
            with patch("monitor.sample", side_effect=samples), patch("monitor.time.monotonic", side_effect=ticks):
                collect(Path(root), stop)
            rows = Store(root).rows()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["values"], [0, 30, 60])
            self.assertEqual(rows[0]["seconds"], 300)

    def test_import_skips_gaps_and_repeats(self):
        with tempfile.TemporaryDirectory() as root:
            head = ",interface,state,bytes_in,bytes_out,\n"
            row = "tcp4 192.0.2.2:45000<->192.0.2.3:443,en0,Established,{},{},\n"
            day = time.strftime("%Y%m%d")
            for i, clock in enumerate(("000000", "000500", "003000")):
                Path(root, f"sockets-{day}-{clock}.csv").write_text(head + row.format(20*i, 10*i))
            store = Store(Path(root, "store"))
            self.assertEqual(load(root, store), 1)
            self.assertEqual(store.rows()[0]["values"], [0, 10, 20])
            self.assertEqual(load(root, store), 0)

    def test_share_export_drops_private_fields(self):
        row = dict(values=[1, 2, 3], local_ip="192.0.2.2", peers=["peer"], end=123, device="d", score=50)
        out = export([row], "snapshot")
        self.assertEqual(set(out), {"version", "contributor", "method", "windows"})
        self.assertEqual(out["windows"], [{"index": 0, "new_sockets": 1, "upload_bytes": 2,
                                           "download_bytes": 3}])

    def test_share_server_consent_owner_access_and_deletion(self):
        token = "t"*32
        data = export([dict(values=[1, 2, 3])], "snapshot")
        body = dict(consent=True, adult_or_guardian=True, region="Ohio", data=data)
        with tempfile.TemporaryDirectory() as root:
            http = server(Submissions(Path(root, "s.sqlite")), token, ("127.0.0.1", 0))
            threading.Thread(target=http.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{http.server_port}"
            def read(auth):
                with urlopen(Request(base+"/export", headers={"Authorization": auth})) as r:
                    return json.load(r)["submissions"]
            try:
                for bad in (dict(body, consent=False), dict(body, data=dict(data, local_ip="x"))):
                    with self.assertRaises(HTTPError):
                        post(base+"/contribute", bad)
                code = post(base+"/contribute", body)["deletion_code"]
                with self.assertRaises(HTTPError):
                    read("Bearer wrong")
                self.assertEqual(read("Bearer "+token), [dict(region="Ohio", data=data)])
                self.assertTrue(post(base+"/delete", {"code": code})["deleted"])
                self.assertEqual(read("Bearer "+token), [])
            finally:
                http.shutdown()
                http.server_close()

    def test_private_lifecycle(self):
        with tempfile.TemporaryDirectory() as root:
            store = Store(root)
            ident = store.alias("this-mac")
            t = int(time.time())
            def record(values):
                return dict(device=ident, values=values, peers=["test-peer"], local_ip="192.0.2.2",
                            seconds=300, kind="Mac")
            for i in range(12):
                assess(store, record([1+i%2, 1000+i, 2000+i]), t-4000+i*300)
            assess(store, record([100, 100000, 100000]), t-300)
            alert = store.rows()[-1]
            self.assertGreaterEqual(alert["score"], 40)
            self.assertTrue(all(r["score"] is None for r in store.rows()[:-1]))
            self.assertIn("Score".lower(), device_page(store.rows()).lower())
            self.assertIn("Security events", events(store.rows(), "token"))
            self.assertIn("Isolation Forest", overview(store.rows()))
            store.review(alert["id"], "Legitimate")
            store.review(alert["id"], "Resolved")
            self.assertEqual(store.rows()[-1]["status"], "Resolved")
            with patch("monitor.BehaviorModel", wraps=BehaviorModel) as fit:
                assess(store, record([100, 100000, 100000]), t)
            self.assertEqual(fit.call_args.args[0][-1], alert["values"])
            store.add(t-RETENTION-1, record([0,0,0]))
            store.prune()
            self.assertEqual(len(store.rows()),14)
            self.assertNotIn(b"192.0.2.2", Path(root, "windows.sqlite").read_bytes())
            self.assertEqual(Store(root).alias("this-mac"), ident)
            store.clear()
            self.assertEqual(store.rows(), [])


if __name__ == "__main__":
    unittest.main()
