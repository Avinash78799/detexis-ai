"""Synthetic tests of evaluation mechanics only. No release data."""
from datetime import datetime, timedelta, timezone
import unittest
from validate_v14 import evaluate


def rows():
    origin = datetime(2024,1,1,tzinfo=timezone.utc)
    for i in range(120):
        site = int(i >= 100)
        yield dict(label=i % 2, path="/home", query_redacted="", dataset=("main","external")[site],
                   ts=(origin + timedelta(seconds=i)).isoformat(), session_id=f"{i:064x}",
                   event_fingerprint=f"{i+200:064x}", site_fingerprint=f"{site:064x}",
                   provenance="operator-reviewed site telemetry", session_source="application_session")


class ValidationTests(unittest.TestCase):
    def test_no_false_positives_is_insufficient(self):
        data = list(rows())
        result = evaluate(data, "external", lambda x: [float(i%2) for i in range(len(x))], .5)
        self.assertFalse(result["quality_passed"])
        for metrics in result["metrics"].values():
            self.assertEqual(metrics["recall"], 1.)
            self.assertEqual(metrics["fpr"], 0.)
            self.assertGreater(metrics["session_fpr_upper_95"], .01)

    def test_reject_unreviewed_or_proxied(self):
        for key in ("session_source", "provenance", "event_fingerprint"):
            data = list(rows())
            data[0][key] = "unknown"
            with self.assertRaises(ValueError):
                evaluate(data, "external", None, .5)

    def test_no_attack_labels_on_other_site(self):
        data = list(rows())
        for row in data[100:]:
            row["label"] = 0
        with self.assertRaisesRegex(ValueError, "Missing class"):
            evaluate(data, "external", lambda x: [0.] * len(x), .5)


if __name__ == "__main__":
    unittest.main()
