# Restoring WAF recall with paired classifiers

The original and supplemented XGBoost classifiers make different errors. On the same WAF Data test split, the supplemented classifier missed 402 positives previously detected and added 42 detections. Its calibration threshold was also higher. Taking the maximum of the raw scores and applying one new threshold still missed many positives.

We keep both classifiers. We calibrate each on the same development split, then divide each score by the sum of that score and its cutoff. Both cutoffs map to 0.5. Shield takes the higher index and checks the combined false-positive budget again. The combined threshold cannot drop below 0.5. An alert explanation identifies the winning component and uses that model's raw-margin SHAP values. The combined index is not a probability.

## Results on reused development data

| Model | WAF positives detected | WAF normal flags | MicroData RCE | MicroData XSS |
| --- | ---: | ---: | ---: | ---: |
| Original | 6,682 | 4 | 78 | 333 |
| Supplemented | 6,322 | 4 | 127 | 436 |
| Paired | 6,724 | 4 | 128 | 437 |
| Scored requests | 9,633 | 35,484 | 2,395 | 2,752 |

Paired WAF recall was 69.80%. All 6,682 original detections were retained. The two models jointly flagged 3/17,948 normal calibration requests. The development request target was a 0.05% Wilson upper bound. We inspected these sources during model selection. These figures are unsuitable as independent release evidence.

The paired model flagged no requests across 17,737 normal LogAtlas HTTP sessions (1,369,405 requests). The 95% Wilson upper bound for sessions was 0.0217%. This source has no labeled attack sessions. It cannot establish session recall. Separate local form inspection plus the pair flagged 465/2,395 URL-scorable MicroData RCE requests. Form inspection remains optional and is excluded from the ML score.

See [paired replay counts](paired-results.json) and the [earlier supplement comparison](FORM-REPLAY.md). Use the same pinned inputs as those experiments.

## LogAtlas URL feature overlap

The [visibility audit](atlas_visibility.py) uses all four [LogAtlas shards](ADVISORY.md)
and the same 74 inputs as the paired classifier. For each parsed HTTP request,
it applies SDK redaction before grouping identical feature vectors. URLs, raw
session identifiers and model inputs stay out of the report.

**The paired classifier missed all 1,369,544 parsed attack requests.**
It also flagged zero normal requests and zero normal sessions. The
[aggregate report and input digests](atlas-visibility.json) cover the
25 December replay. This failed diagnostic is a reason to withhold
automatic alerts. The [separate behavior rule](ADVISORY.md#separate-behavior-alert-for-path-enumeration)
uses response status and recent activity that the classifier never sees.
Do not count that rule's findings as model detections.

Normal traffic produced 2,772 distinct vectors across 1,369,405 requests.
Among 1,369,544 requests from individual attack records, 5,087 shared an
input vector with at least one normal request. A deterministic classifier
using these inputs must make the same decision for both. Most attack records
had no exact match in this particular normal sample. That does not establish
that they are recognizable on a different website.

At the release target of 1%, the Wilson limits allow at most 13,465 flagged
normal requests and 151 affected normal sessions in these samples. An input
that exceeds either limit by itself must go unflagged. Such inputs accounted
for 2,632 attack requests. The audit gives all other attack-only vectors
full credit. For mixed vectors it allocates the remaining normal request
budget in decreasing order of attack hits per normal request, allowing a
fraction of the final vector. This relaxation ignores cumulative session
costs after testing each vector separately. It deliberately overestimates
what a model could detect. The resulting ceiling is a diagnostic, never a
measured recall, a fitted threshold or independent validation.

Run from the Shield folder with the ML dependencies, pyarrow 26.0.1 and the
training files listed above. Omit `--paired` for a feature-only audit.

```powershell
python ml/atlas_visibility.py $DatasetFolder --paired
```

The optional replay fits only on the original development sources and
checks both component cutoffs and the combined threshold against
`paired-results.json` before scoring. Individual attack rows do not establish
attack sessions. Keep this dataset out of the release decision.

## Independent SR-BH request and grouping audit

We froze the model and cutoffs before scoring the [corrected SR-BH 2020 file](https://huggingface.co/datasets/mattebit/SR-BH2020-fix/tree/68522d6278abcdd85761b934154b48b23fce4b95). The publisher warns about automated relabeling and possible errors. The [collection description](https://fkie-cad.github.io/COMIDDS/content/datasets/sr_bh_2020/) also documents a shared source address. This is a diagnostic on a different source. Its labels have not been independently reviewed for Shield.

[Aggregate results](srbh-results.json) from the verified 443,694,995-byte CSV:

| Measure | Result |
| --- | ---: |
| Rows read | 907,815 |
| Ambiguous class indicators excluded | 126,003 |
| Unscorable targets excluded | 459 |
| Labeled attack requests flagged | 252,398 / 382,163 (66.04%) |
| Normal requests flagged | 10 / 399,190 (0.00251%) |
| Normal request Wilson upper bound | 0.00461% |
| Normal requests with a usable login marker | 24,678 / 399,190 |
| Distinct markers with normal traffic flagged | 1 / 22 (4.55%) |
| Group Wilson upper bound | 21.80% |

The audit hashes a single WordPress logged-in cookie value in memory to check grouping coverage and emits counts only. It ignores test cookies and rows with conflicting login markers. Cookies do not enter model inputs or exported reports. Reuse, missing cookies and mixed traffic make these groups unsuitable as confirmed sessions. The request estimate cannot stand in for the session estimate. The grouped sample fails even if accepted as sessions, and a separate temporal evaluation is still outstanding. Keep automatic ML-only alerts disabled.

Save the verified input privately under the name `data_capec_multilabel_fix.csv`. The replay validates its SHA-256 before parsing. Do not commit raw logs, markers or tokens.

## Training and evaluation

Run `python ml/paired_replay.py $DatasetFolder` for a development replay. It does not write deployable models. The independent SR-BH audit uses `python ml/srbh_replay.py $DatasetFolder`.

For the release pipeline, use reviewed data with real session boundaries, the source information described in [the training guide](README.md), and a separate training-only JSONL supplement. Each supplemental record requires dataset, path, query_redacted and an integer label. Exact projected overlaps with all primary and independent rows are removed. Repeated supplementary targets are deduplicated and conflicting additions excluded. Source independence must still be reviewed.

```powershell
python ml/train.py $Records $NewArtifactDirectory --cross-dataset $IndependentDataset --model paired --supplement $TrainingSupplement
```

The operating threshold must satisfy both request and session bounds on calibration. The same threshold must meet those limits and minimum recall on the temporal and independent splits. No supplemental row counts as release evidence. The model loader verifies the artifact digest and recomputes the gates from observed counts. No paired model is deployed by running these diagnostics.
