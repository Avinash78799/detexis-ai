# Standalone XGBoost candidate 14

This offline candidate never opens incidents. It uses 74 existing sensor URL
features and 25 additional counts of URL structure, vocabulary groups,
address fragments and punctuation. The inputs are a bounded path and
redacted query. No cookies, complete bodies, user IDs or WAF decisions are inputs.
The candidate is frozen at the digest and cutoff in [results](v14-results.json).
The training run used 53,129 rows and 240 depth-five trees. Rare syntax
and address features receive the same increased weight in both classes.
Calibration uses the existing 0.05% request-level Wilson upper bound.
Predictions use a strict greater-than comparison.

## New request-level evaluation

The [test shard](https://huggingface.co/datasets/vyykaaa/dataset-web-attack/tree/d13754ff3408c64aa0e2d73e6fabbcac4f335ddc/data)
was acquired after training. The source provides raw_request, label and
attack_type. Dataset lineage and application sessions cannot be verified.
We excluded 427 unusable rows and 342 exact matches to reserved redacted
targets, grouped the remainder by path and redacted query, and discarded
three targets with inconsistent labels or attack families. This reduces
duplicate bias. Shared templates and body-only attacks remain limitations.

| Distinct URL targets | Current advisory | Candidate |
|---|---:|---:|
| Anomalous | 176/441 | 298/441 |
| Benign flagged | 0/236 | 0/236 |
| SSRF | 11/77 | 63/77 |
| Command injection | 0/12 | 3/12 |

The [new comparison](v14-external.json) gives a 1.60% upper bound on the
benign request flag rate at 95% confidence. This exceeds the 1% release
limit. Request counts cannot establish the session flag rate.

## Development evidence

On the reused WAF Data sample the candidate identified 7171/9633 positives
and flagged 4/35484 benign targets. On MicroData it flagged 193/2395
readable RCE requests, 909/2890 SSRF and 0/72127 benign. MicroData uses
same-source supplementary training with test URLs reserved. These results
do not establish performance on production traffic. The candidate does
not model login history. Evaluate account attacks separately.

## Reproduce

Use the existing [paired replay environment](PAIRED.md) and the test shard
above. Run from detexis-shield with backend, sensor-sdk, ml and the PyArrow
installation on PYTHONPATH. Keep local data and candidates outside the repo.

```powershell
python ml/standalone_v14.py $DatasetFolder $CandidateFolder
python ml/external_v14.py $DatasetFolder $CandidateFolder $ExternalTestParquet
python ml/replay_v14.py $DatasetFolder $CandidateFolder
python ml/check_v14.py
python ml/validate_v14.py "$CandidateFolder/candidate.json" $ReviewedJsonl --cross-dataset $HeldOutSite
```

The last command needs timestamped, owner-reviewed Shield application
session exports from at least two independent sites. A model trained on
different inputs or with a different digest requires a new review. This
validator checks calibration, temporal and cross-site partitions without
refitting. With zero errors each needs at least 381 benign sessions and
both classes, with request recall at least 10% and upper 95% Wilson bounds
at most 1% for both benign sessions and requests. A passing evaluation
still requires integrating and verifying the exact model in the runtime.
Never rename the report as a production model or override the release gate.

## Cross-source behavior check

[WordPress and LogAtlas replay](v14-replay.json) shows why the new URL
model remains offline. It flagged 5/9105 normal WordPress transactions
but missed all 1892 brute-force requests. On LogAtlas it flagged 114 of
17737 normal HTTP sessions and missed every one of 1369544 labeled attack
requests. Many of these requests look ordinary individually. The normal
sessions and individual attack records cannot substitute for two sites
with reviewed session labels.

A separate [exploratory burst study](v14-bursts.json) fits an empirical
tail on distinct missing GET paths per client-minute from 43797 historical
[shop client-minutes](https://zenodo.org/records/18895701). The reference
log has no ground truth and may include crawlers. At a tail of 0.0001,
the observed cutoff was 12 routes. On the previously studied LogAtlas
traffic it flagged 1342680 attack requests grouped in only 90 minutes
and no normal HTTP sessions. This is a behavior diagnostic. It adds no
detections to the reported URL model and does not establish live accuracy.
The deployed rule still requires 40 routes. A lower cutoff could flag
broken links and legitimate crawling. Evaluate multiple real sites first.

Run `python ml/burst_v14.py $DatasetFolder $OutputJson` for that study.
