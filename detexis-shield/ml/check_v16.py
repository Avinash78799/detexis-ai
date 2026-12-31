"""Regression tests for chronology, privacy and denominators in sequence replay."""
import unittest
import tempfile
import json
from pathlib import Path

import numpy as np

from sequence_data import Writer
from sequence_v16 import DTYPE, evaluate, prefixes, calibrate, fit, scores, shards, verify_counts


def row(second, route, client=1, status=2, label=0):
    return (client, route, second, 0, 0, 0, status, label, -1)


def vectors(events):
    return [x for x, *_ in prefixes(np.array(events, dtype=DTYPE))]


class ReplayTests(unittest.TestCase):
    def test_future_paths_and_labels_cannot_change_prefix(self):
        prefix = [row(2, 9), row(2, 3, status=4), row(3, 9)]
        x = vectors(prefix)
        self.assertEqual(x, vectors(prefix + [row(3, 8), row(4, 3)])[:3])
        self.assertEqual(x, vectors([(*r[:-2], 1, 3) for r in prefix]))
        self.assertEqual([r[1] for r in x], [1, 2, 2])
        self.assertEqual([r[4] for r in x], [0, 1, 1])

    def test_isolation_and_sorting(self):
        x = vectors([row(60, 1), row(59, 2), row(58, 3), row(58, 1, client=2)])
        self.assertEqual([r[:4] for r in x], [(1,1,0,0), (2,2,1,1), (1,1,0,0), (1,1,0,0)])

    def test_capped_counters(self):
        self.assertEqual(vectors([row(10,i) for i in range(240)])[-1][:2], (128,128))

    def test_mixed_window_and_strict_boundary(self):
        stats = evaluate([(.6,0,10,True),(.7,0,10,False),(.7,1,-1,False),
                          (.9,1,-1,False),(.7,0,10,True)], .6)
        self.assertEqual(stats["requests"]["attack"]["minutes_hit"], 1)
        self.assertEqual(stats["requests"]["normal"]["minutes_hit"], 2)
        self.assertEqual(stats["flagged_sessions"], 1)
        self.assertEqual(stats["fpr"], 2/3)
        self.assertEqual(stats["recall"], 1)

    def test_new_keys_and_host_partition(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)/"one"
            w = Writer(out)
            try:
                for host in ("a", "b"):
                    w.add("fit", host+"\0client", 5, "/privatepath?secret=value", "GET", 200, 0)
            finally:
                w.close()
            self.assertNotEqual(w.token("client"), Writer(Path(temp)/"two").token("client"))
            rows = np.concatenate(list(shards(out, "fit", 2)))
            self.assertEqual(len(set(rows["source"])), 2)
            for value in (b"privatepath", b"secret", b"client"):
                self.assertNotIn(value, rows.tobytes())
            with self.assertRaises(ValueError):
                list(shards(out, "fit", 3))

    def test_reject_unfinished_export_before_training(self):
        with tempfile.TemporaryDirectory() as temp:
            out = Path(temp)
            counts = dict(fit=1, calibration=1, later=1, external=1)
            (out/"ready.json").write_text(json.dumps(counts))
            for part in counts:
                (out/(part+"-00.bin")).write_bytes(bytes(DTYPE.itemsize))
            self.assertEqual(verify_counts(out), counts)
            (out/"external-00.bin").write_bytes(b"")
            with self.assertRaisesRegex(ValueError, "external"):
                verify_counts(out)

    def test_fit_and_calibration(self):
        batch = np.array([row(i, i, client=i, label=i%2, status=2+2*(i%2))
                          for i in range(1000)], dtype=DTYPE)
        model = fit([batch])
        threshold = calibrate(scores(model, [batch]))
        report = evaluate(scores(model, [batch]), threshold)
        self.assertEqual(report["fpr"], 0)
        self.assertEqual(report["recall"], 1)
        with self.assertRaises(ValueError):
            calibrate([(.5, 0, 0, True)])


if __name__ == "__main__":
    unittest.main()
