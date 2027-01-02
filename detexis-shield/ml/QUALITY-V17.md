# Redacted URL specialist, experiment 17

Decision: keep offline. The strict model improves RCE and SSRF recall on
previously unseen projected URLs but catches only 2,687 of 36,962 WAF
attack requests (7.27%). This misses the 10% recall floor even before
the independent application-session check. No production settings changed.

| Request subset | Evaluated | url-gbt-2 hits | Specialist hits | Strict hits |
| --- | ---: | ---: | ---: | ---: |
| MicroData validation RCE | 76 | 12 | 61 | 47 |
| MicroData validation SSRF | 127 | 6 | 104 | 92 |
| MicroData validation benign | 1,390 | 0 | 16 | 4 |
| MicroData test RCE | 114 | 20 | 97 | 71 |
| MicroData test SSRF | 113 | 5 | 88 | 77 |
| MicroData test benign | 1,397 | 0 | 15 | 3 |
| WAF attacks | 36,962 | 10,202 | 6,562 | 2,687 |
| WAF benign | 72,385 | 1,479 | 434 | 85 |

Each hit on a benign row is a false positive. The deployed advisory
baseline and the candidate are evaluated on the same subset. Prior
baseline training overlap is unknown. Adding the original specialist to
the baseline flags 1,913 WAF benign requests, above the 1% budget.

## Reproduce

Use the existing ML environment with scikit-learn 1.6.1 and PyArrow,
and backend, sensor-sdk and ml on PYTHONPATH. Run
`python ml/recall_v17.py PATH_TO_OUTPUTS`. See [counts](recall_v17.json)
for exclusions. Only aggregate counts and thresholds are saved.

Training uses MicroData shard 00005. Hashing a lowercased projected
path and redacted query assigns unique examples to training or calibration.
Four conflicting inputs are discarded. The initial cutoff uses the upper
0.999 quantile of 738 calibration negatives. The stricter margin of two
was explored after viewing the first results. Both evaluations are
exploratory. Evaluation files may overlap one another and rows can repeat.
Do not pool them or use them as a fresh release holdout.

Most original inputs overlap the fit or calibration shard after projection
or lack usable targets. Only 114 of 3,132 RCE and 113 of 3,126 SSRF
test rows qualified. These rates cannot establish whole-site coverage.
The next release test requires a frozen artifact and separately reviewed
normal and attack traffic with application session IDs from at least two
independent sites, as required by validate_frozen.py. No such exports
were available. Do not substitute reconstructed client time windows.
