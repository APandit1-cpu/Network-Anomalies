import csv
import io
import tempfile
import time
import unittest
from unittest.mock import patch
from behavior import BehaviorModel
from collections import Counter
from pathlib import Path

from monitor import accumulate, assess, collect, parse_snapshot
from monitor_ui import device_page, events, overview
from private_store import RETENTION, Store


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
