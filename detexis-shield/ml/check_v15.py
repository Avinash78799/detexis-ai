"""Regression checks for redacted URL features and dataset isolation."""
import unittest

from check_v14 import rows
from strict_v15 import strict_cutoff
from heldout_v15 import group
from standalone_v15 import features, baseline
from validate_v14 import evaluate


class CandidateTests(unittest.TestCase):
    def test_cutoff_uses_only_benign_maximum(self):
        self.assertEqual(strict_cutoff([0, 1, 0], [.5, .9, .6]), .6)
        with self.assertRaises(ValueError):
            strict_cutoff([1], [.9])

    def test_fixed_width(self):
        for path, query in [("/", ""), ("/docs", "a=1&b=2"), ("/search", "q=caf%C3%A9")]:
            original = baseline(path, query)
            encoded = features(path, query)
            self.assertEqual(encoded[:len(original)], original)
            self.assertEqual(len(encoded), len(original) + 11)

    def test_context_is_per_value(self):
        self.assertEqual(features("/", "a=http&b=localhost")[-10], 0)
        self.assertEqual(features("/", "a=http%3A%2F%2Flocalhost")[-10], 1)
        self.assertEqual(features("/", "a=172.32.0.1")[-11], 0)

    def test_discard_overlap_and_conflicts(self):
        counts, sample = group([("/a", "normal"), ("/b", "normal"), ("/b", "anomalous"),
                                ("/c", "normal"), ("/c", "normal"), ("", "unknown")], {("/a", "")})
        self.assertEqual(counts["overlap"], 1)
        self.assertEqual(counts["conflicting_pairs"], 1)
        self.assertEqual(sample, [(("/c", ""), 0)])

    def test_small_sessions_do_not_pass(self):
        def predict(x):
            self.assertEqual(x.shape[1], len(features("/", "")))
            return [i % 2 for i in range(len(x))]
        result = evaluate(list(rows()), "external", predict, .5, encode_pair=features)
        self.assertFalse(result["quality_passed"])


if __name__ == "__main__":
    unittest.main()
