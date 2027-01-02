# Standalone URL classifier evaluation

The candidate extends the four request features with 65 URL statistics from the shared advisory feature extractor. It makes its own decision without the advisory score, rule hits, WAF messages, response status, network address or request body. A validated positive creates one notification per incident. No model from this offline comparison is eligible for automatic alerts.

## Comparison protocol

Both XGBoost models use the same 54,195 training examples and 23,544 calibration examples from the [advisory splits](ADVISORY.md). We set the request calibration Wilson upper bound to 0.05% for this diagnostic. This does not provide session validation. The model architecture uses 100 depth-three trees with learning rate 0.05. Thresholds were chosen before scoring the additional external sources. These results compare two standalone models. The live advisory uses different trees.

| Reused evaluation split | Four features | 69 features |
| --- | ---: | ---: |
| WAF Data positives | 1,435 / 9,633 | 3,380 / 9,633 |
| WAF Data normal flags | 6 / 35,484 | 8 / 35,484 |
| SecureAI positives | 320 / 1,101 | 475 / 1,101 |
| WAF-Bench positives | 0 / 47 | 8 / 47 |

## Additional external sources

- [ModSecurity production blocks](https://zenodo.org/records/17178461) yielded 151,000 parsable requests of 151,011. The two models flagged 918 and 921 respectively. WAF agreement is weak and does not measure verified recall.
- [Online shop traffic](https://zenodo.org/records/18895701) yielded 178,939 requests. Neither model flagged any. No benign ground truth is assumed.
- [SOC-MLD](https://zenodo.org/records/23097106) reports 58 normal sessions in class_session_distribution.csv. Even zero errors would have a 6.21% upper bound. No identifiers were inferred from its access logs.

### Independent [ModSec-WP WordPress testbed](https://zenodo.org/records/21872151)

We parsed 108,883 rows, removed 81,197 repeated transaction IDs and excluded 20 unique IDs with conflicting labels. We used the first URL per remaining transaction, with SDK projection. We used no attack labels for training or threshold selection from these four external sources.

| Label | Transactions | Four-feature flags | URL model flags |
| --- | ---: | ---: | ---: |
| Normal | 9,105 | 0 | 0 |
| SQL injection | 12,820 | 0 | 11,500 |
| File inclusion | 1,006 | 0 | 125 |
| Cross-site scripting | 1,586 | 0 | 11 |
| Remote code execution | 1,257 | 0 | 0 |
| Brute force | 1,892 | 0 | 0 |

The URL model flagged 11,636 of 18,561 labeled attack transactions. SQL injection accounts for 11,500 flags and all its rows came from a single source address. The normal transactions cover only six addresses and have no session IDs. Addresses and transaction IDs cannot stand in for separate sessions. No deployment claim follows from these request counts. URLs alone can omit critical evidence from bodies and multi-request behavior.

## Reproduce and release

Use the [private training files and pinned environment](ADVISORY.md), including pyarrow. Save the CC BY 4.0 files from the Zenodo records above and ModSec-WP as zen-17178461, zen-18895701 and zen-21872151 respectively. Do not extract or execute downloaded scripts. The comparison checks SHA-256 before parsing each external input. It prints only aggregate results. The SOC-MLD session count was checked separately in the published summary.

```powershell
python ml/compare_standalone.py $DatasetFolder
```

The [aggregate results](standalone-results.json) carry alert_eligible=false. They cannot be loaded as a model. When reviewed canonical data is available, use the existing time and session split with the URL feature option.

```powershell
python ml/train.py $Records $NewArtifactDirectory --model xgboost --url-features --cross-dataset $IndependentDataset
```

A URL model must reach at least 10% recall and at most 1% Wilson 95% upper bounds for both request and session false positives on calibration, temporal test and independent test. Each split needs at least 381 benign sessions even with zero errors. The runtime checks the counts again before deserialization. Review source independence, class coverage and the session boundaries before mounting any artifact. The URL profile expects the same redacted fields as the worker. Model failure preserves rules and advisory scoring.
