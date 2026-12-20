# URL-GBT-1 advisory model

The beta runs this model in the worker and the signed-in request inspector when SHIELD_ADVISORY_ML=1. Set the variable on both API and worker. Remove it and recreate both to turn scoring off. The stored event contains a model version and threshold flag. This model never writes a rule finding, opens an incident, sends an alert or blocks a visitor. The existing SHIELD_MODEL_DIR release gates for automatic alerts remain in effect.

The 64 shallow boosted trees use bounded counts of symbols, syntax and words in a path and redacted query. No request bodies, cookies, IPs or host names enter the model. The worker recomputes features and stores no additional raw fields. A missing or corrupted artifact leaves requests unscored. The JSON predictor was checked against scikit-learn for every calibration and evaluation row with absolute tolerance 1e-12 and identical threshold decisions.

## Evidence and limitations

Training used 12,973 projected requests. Calibration used 23,544 separate examples and a nominal 0.5% Wilson upper bound on the normal flag rate. The score is uncalibrated and is never shown as an attack probability. All splits remove repeated path and redacted query pairs, keeping the first label. This can exclude body-only attacks and changes the denominator. Counts below apply only to this filtered sample.

| Source | Normal flagged | Positive flagged |
| --- | ---: | ---: |
| SecureAI test | 0 / 194 | 692 / 1,101 |
| WAF-Bench independent test | 0 / 15 | 5 / 47 |
| WAF Data v2 sampled test | 129 / 35,484 | 2,123 / 9,633 |

WAF Data uses normal and anomalous labels. Its sampled normal flag rate was 0.364% and anomaly recall was 22.0%. Some anomalies have no URL evidence. WAF-Bench is a small independent check, with low sensitivity. The SecureAI set includes generated modifications. Exact deduplication cannot exclude related templates, shared sources or session dependencies. No production false-positive rate is established.

Replaying the [same CIC windows](CIC-DOWNLOAD-AUDIT.md) flagged 0/204 benign, 23/46 XSS and 0/20 brute-force-associated observations. The preceding [comparison](SOURCE-COMPARISON.md) flagged 69 and 127 benign-associated requests. This is a regression comparison on previously seen flow associations. Individual request labels, reviewed modern traffic, temporal holdout and independent session bounds remain necessary for automatic alerting.

## Attribution and reproduction

The following datasets were projected to URL features for defensive classification. Raw rows are excluded from the repository. License descriptions come from the dataset cards.

- [SecureAI-SE HTTP Attack Requests](https://huggingface.co/datasets/SecureAI-SE/http-attack-requests/tree/9ada662402e0620cc4e3bd32b2cc3c2025bb3804), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). The authors describe CSIC-based envelopes and modified values. Rename the three data shards secure-train.parquet, secure-validation.parquet and secure-test.parquet.
- [notesbymuneeb AI WAF Dataset](https://huggingface.co/datasets/notesbymuneeb/ai-waf-dataset/tree/1b4d732b3c227fe2345240cbb7e6c30e936ed81b), MIT, synthetic. Rename the training shard muneeb-train.parquet.
- [puyang2025 WAF Data v2](https://huggingface.co/datasets/puyang2025/waf_data_v2/tree/b035dc17f875f1f732c10654709abed66a4e9742), MIT. Use waf-eval.parquet and waf-test.parquet. Sampling uses the first SHA-256 byte of the URL modulo 8 and 4 respectively.
- [netgoat-ai WAF-Bench](https://huggingface.co/datasets/netgoat-ai/WAF-Bench/tree/674f8bdcfc2d177beaf323cb80d3d889baaff063), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Rename test.jsonl to bench-test.jsonl. This set is for testing only.

Use the pinned training environment with pyarrow 26.0.1. From the Shield directory run the following commands with private input paths. Compare [all source and artifact hashes](advisory-results.json) before considering a release. A new artifact requires a separate review and digest change.

```powershell
python ml/train_advisory.py $DatasetFolder $CandidateFolder
python ml/compare_cic_advisory.py $WindowFolder $FlowArchive $TsharkImage
```
