# Standalone URL model v15

**Decision: offline only.** The release criteria in [v14](QUALITY-V14.md)
still apply. Automatic incidents based on the model alone remain disabled.

The candidate adds 11 features. It measures the strongest structural signal
in the path or in a single redacted query value, keeping unrelated query
parameters separate. It uses the same 53,129 training rows as v14. The
experimental request calibration budget also changed from 0.05% to 0.1%
for the 95% upper bound. Gains therefore reflect both changes. The session
release limit remains 1%. The model digest and cutoff are in the
[training results](v15-results.json).

| Request benchmark | v14 recall | v15 recall | v15 benign flags |
| --- | ---: | ---: | ---: |
| WAF test sample | 74.44% | 83.26% | 12 / 35,484 |
| [Separate web-attack shard](v15-external.json) | 67.57% | 77.32% | 0 / 236 |
| MicroData RCE | 193 / 2,395 | 344 / 2,395 | shared below |
| MicroData SSRF | 909 / 2,890 | 1,000 / 2,890 | 0 / 72,127 |
| [WAF heldout](v15-heldout.json) | 84.77% | 91.15% | 4,854 / 52,640 |

The [heldout split](https://huggingface.co/datasets/puyang2025/waf_data_v2/tree/b035dc17f875f1f732c10654709abed66a4e9742)
is a new test from the same WAF publisher. The evaluator reads only URL
and label. Of 147,188 rows, it excluded 38,328 overlaps and 19 unusable
rows, then collapsed duplicates to 87,552 redacted pairs. The benign
flag rate rose from 4.30% to 9.22%. Neither model passed. These URLs
cannot supply reviewed site identities, session boundaries or evidence of
independent collection. The 236 benign observations in the smaller test
give a 1.60% Wilson upper bound even with zero observed false positives.

## Conservative operating point

The [strict cutoff](v15-strict.json) of 0.997046172618866 reduced false
positives to 230 / 52,640 (0.437%, 95% upper bound 0.497%) on heldout,
with 11,347 / 34,912 attacks detected (32.50%). The original WAF test
recorded 3 / 35,484 false positives and 36.71% recall. These request
results cannot establish a session false-positive rate. Pass --strict to
the session validator to test this exact cutoff without recalibration.

## Login and execution coverage

On the previously studied WordPress benchmark, the URL classifier flagged
46 of 9,105 benign transactions, 647 of 1,257 RCE requests and none of
1,892 brute-force requests. Keep login behavior detections independent.
The experiment does not include their detections in model recall.

The [LogAtlas replay](v15-replay.json) at the default v15 threshold
flagged 144 of 17,737 normal HTTP sessions and detected 40 of 1,369,544
individually labeled attacks (0.0029% recall). Raising the threshold on
the same scores can detect at most those 40. This fails even the 10%
recall minimum. The attack rows are individual requests and have no
verified application session grouping.

## Reproduce

Use the [v14 environment and inputs](QUALITY-V14.md). In the output
folder put the pinned heldout.parquet. Keep data and models outside Git.
The stricter threshold experiment uses the largest benign calibration
score and the same strict greater-than decision. It was proposed after
seeing the heldout result and counts as exploratory.

```powershell
python ml/standalone_v15.py $Data $Out
python ml/standalone_v15.py $Data $Out --external $ExternalTestParquet
python ml/standalone_v15.py $Data $Out --replay
python ml/heldout_v15.py $Data "$Out/heldout.parquet" $V14 $Out
python ml/strict_v15.py $Data $Out
python -m unittest check_v14 check_v15
python ml/validate_v15.py --strict "$Out/candidate.json" $ReviewedJsonl --cross-dataset $HeldOutSite
```

The final command needs operator-reviewed application sessions from at
least two sites. Keep original site, time and session boundaries. A public
request benchmark or inferred IP grouping cannot replace these exports.
