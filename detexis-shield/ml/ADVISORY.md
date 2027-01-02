# URL-GBT-2 advisory model

The beta runs this model in the worker and the signed-in request inspector when SHIELD_ADVISORY_ML=1. Set the variable on both API and worker. Remove it and recreate both to turn scoring off. The stored event contains a model version and threshold flag. This model never writes a rule finding, opens an incident, sends an alert or blocks a visitor. The existing SHIELD_MODEL_DIR release gates for automatic alerts remain in effect.

The 96 shallow boosted trees use bounded counts of symbols, syntax and words in a path and redacted query. No request bodies, cookies, IPs or host names enter the model. The worker recomputes features and stores no additional raw fields. A missing or corrupted artifact leaves requests unscored. The JSON predictor was checked against scikit-learn for every calibration and evaluation row with absolute tolerance 1e-12 and identical threshold decisions.

## Evidence and limitations

Training used 54,195 projected requests including a deterministic sample from WAF Data v2. The 23,544 calibration examples set a nominal 0.05% Wilson upper bound on the normal flag rate. The score is uncalibrated. We remove repeated path and redacted query pairs, keeping the first label. The original test inputs were reserved before expanding training. This excludes some body-only attacks. These are repeated development benchmarks and cannot establish production performance.

| Source | Normal flagged v1 → v2 | Positive flagged v1 → v2 |
| --- | ---: | ---: |
| SecureAI test | 0 → 0 / 194 | 692 → 736 / 1,101 |
| WAF-Bench independent source | 0 → 0 / 15 | 5 → 12 / 47 |
| WAF Data v2 sampled test | 129 → 9 / 35,484 | 2,123 → 4,702 / 9,633 |

WAF anomaly recall rose from 22.04% to 48.81%. The normal flag rate fell from 0.364% to 0.0254%. Anomalies can lack URL evidence. SecureAI includes generated modifications and WAF-Bench is small. Exact deduplication cannot exclude related templates or session dependencies.

Replaying the [same CIC windows](CIC-DOWNLOAD-AUDIT.md) again flagged 0/204 benign, 23/46 XSS and 0/20 brute-force-associated observations. These are previously examined flow associations. Login behavior needs separate detection.

## Session diagnostics

We evaluated all four [LogAtlas Defense Set shards](https://huggingface.co/datasets/chYassine/LogAtlas-Defense-Set/tree/83cd2dd6f70cfb7c018f8b9a3513a843d8d0fd8e). Name them ranged-atlas-train-00000-of-00004.parquet through ranged-atlas-train-00003-of-00004.parquet in the private dataset folder. Only 17,737 of 26,996 session rows contained an HTTP target the evaluator could score. All session rows had normal labels. The attack rows are individual records. Counting them as attack sessions would invalidate the evaluation.

The initial 0.81287 threshold flagged 186 normal sessions. The tighter calibration target yielded 0.9530044773479498 and flagged 0/17,737 normal sessions (0/1,369,405 parsed requests). Both thresholds missed all 1,369,544 parsed attack records. The model trees were identical. These results provide no evidence of adequate attack recall on this source.

For a second diagnostic we used [labeled web logs](https://www.kaggle.com/datasets/mahendradata/web-server-access-logs-labeled) with [keyword labels](https://github.com/mahendradata/web-log-keyword-heuristics). We sampled clients by the first SHA-256 byte of IP, NUL and user agent modulo 32. Bucket 0 informed development. In bucket 1, the model flagged 0/270,841 normal and 0/56 positive requests. Splitting clients after 30 minutes idle gave 0/10,249 normal and 0/31 positive groups flagged. The archive SHA-256 was d77b73b4966f432302b2a9dc2d58853ecf72d4e2aefd75d79c84a669015e5192.

Neither diagnostic establishes attack recall on verified sessions. Automatic ML alerts remain disabled pending independently reviewed request labels, time-separated tests and session-level validation.

## Separate behavior alert for path enumeration

Run `python ml/replay_enumeration.py $DatasetFolder` against the LogAtlas shards above.
The URL classifier still misses this source. The worker independently checks for 40 distinct normalized GET routes returning 404 per site and source in one fixed minute. The Redis set holds up to 40 path digests and expires after 120 seconds. The rule creates a medium incident with a deduplicated notification. Review crawlers, broken links and shared proxy addresses before treating a burst as malicious.

Offline replay flagged 1,340,031 of 1,369,544 parsed attack records (97.845%) across 90 host/source minutes and zero of 1,369,405 parsed normal requests. Only 28 normal requests qualified for counting. The replay uses logged timestamps and host/client pairs, with file order breaking timestamp ties. Production uses receipt time, site and daily client hashes. Batching and delayed delivery can change the result. The same dataset informed rule design, and the many requests in each burst are correlated. This diagnostic cannot validate ML, estimate the rate on live traffic or measure independent attack sessions.

## Attribution and reproduction

The following datasets were projected to URL features for defensive classification. Raw rows are excluded from the repository. License descriptions come from the dataset cards.

- [SecureAI-SE HTTP Attack Requests](https://huggingface.co/datasets/SecureAI-SE/http-attack-requests/tree/9ada662402e0620cc4e3bd32b2cc3c2025bb3804), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The authors describe CSIC-based envelopes and modified values. Rename the three data shards secure-train.parquet, secure-validation.parquet and secure-test.parquet.
- [notesbymuneeb AI WAF Dataset](https://huggingface.co/datasets/notesbymuneeb/ai-waf-dataset/tree/1b4d732b3c227fe2345240cbb7e6c30e936ed81b), MIT, synthetic. Rename the training shard muneeb-train.parquet.
- [puyang2025 WAF Data v2](https://huggingface.co/datasets/puyang2025/waf_data_v2/tree/b035dc17f875f1f732c10654709abed66a4e9742), MIT. Use waf-train.parquet, waf-eval.parquet and waf-test.parquet. Sampling uses the first SHA-256 byte of the URL modulo 32, 8 and 4 respectively.
- [netgoat-ai WAF-Bench](https://huggingface.co/datasets/netgoat-ai/WAF-Bench/tree/674f8bdcfc2d177beaf323cb80d3d889baaff063), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Rename test.jsonl to bench-test.jsonl. This set is for testing only.

Use the pinned training environment with pyarrow 26.0.1. From the Shield directory run the following commands with private input paths. Compare [all source and artifact hashes](advisory-results.json) before considering a release. A new artifact requires a separate review and digest change.

```powershell
python ml/train_advisory.py $DatasetFolder $CandidateFolder
python ml/evaluate_sessions.py $DatasetFolder
python ml/evaluate_proxy_groups.py $LogArchive
python ml/compare_cic_advisory.py $WindowFolder $FlowArchive $TsharkImage
```
