# Detector replay and standalone release decision

The behavior checks and the classifier use different evidence. HTTP 200 does not establish authentication success. The new rule counts POST submissions per site and daily source hash in the preceding 60 seconds. It reports rapid submissions at 30 requests on login routes and 60 on XML-RPC routes, respecting a higher site login threshold. This is a medium notification for review. XML-RPC automation and shared clients may be legitimate. It never reads passwords, cookies or bodies. The existing failed-login rule remains separate.

The XSS detector recognizes additional inline event handlers. The execution detector looks for command chains and server-side calls with execution context. A match cannot establish whether code ran. The scanner and rule engine do not execute requests from these datasets.

## Development replay

We examined [ModSec-WP](https://zenodo.org/records/21872151) to design the changes. Its results are development diagnostics. Compared with the [previous evaluation](STANDALONE.md), the same exclusions apply. We used log timestamps and source addresses with daily resets to simulate the worker. Real receipt times may differ. A flag counts a matching transaction, while incident notifications are grouped.

| WordPress transaction class | Matching detector | Transactions |
| --- | ---: | ---: |
| XSS | Markup and script patterns | 1,134 / 1,586 |
| Brute force | Rapid submissions | 1,741 / 1,892 |
| RCE | Command or code execution patterns | 216 / 1,257 |
| Normal | XSS | 3 / 9,105 |
| Normal | Submission burst or execution | 0 / 9,105 |

The earlier XSS and command checks matched 232 and 149 respectively. The failed-login check missed these brute-force records. Other rules may also trigger on the same requests. Of the execution requests, 301 shared a projected URL with normal traffic. A URL-only classifier cannot reliably distinguish identical inputs.

## Candidate classifier

The 74-feature XGBoost profile adds five syntax indicators. The weighted fit uses 180 depth-four trees and samples 65% of columns per tree. Both classes receive weight 12 on examples containing a tag handler, inline handler, server call or shell chain. We chose this candidate after examining development results. We used the previous request calibration target of 0.05% for replay, separate from the release checks. No session IDs are invented.

| Source | Positive flags | Normal flags |
| --- | ---: | ---: |
| Sampled WAF Data | 6,682 / 9,633 | 4 / 35,484 |
| WordPress | 13,876 / 18,561 | 3 / 9,105 |
| LogAtlas normal sessions | No labeled attack sessions | 0 / 17,737 sessions |
| MicroData XSS and RCE | 333 / 2,752 XSS and 78 / 2,395 RCE | 0 / 72,127 scored benign requests |

The WordPress classifier flagged 1,210 XSS, 276 RCE and zero brute-force requests. These are separate counts from the behavior checks. The normal LogAtlas session upper bound was 0.0217%. These checks do not establish positive session recall or temporal performance. MicroData RCE recall is only 3.26%. Keep standalone automatic alerts disabled.

## Additional data and reproducibility

The [Aristotle University library dataset](https://zenodo.org/records/3477932) supplies 67,352 distinct IDs in simple_features.csv, including 53,858 non-robot rows. These are **bot labels**. The URL endings were masked, and session aggregates cannot reconstruct request-level evidence. Downloading its 3.2 GB raw log would not resolve that problem.

Use the [training and calibration inputs](ADVISORY.md), the [WordPress workbook](STANDALONE.md) and the four LogAtlas files. Use the test split from [MicroData](https://huggingface.co/datasets/neuroX3/MicroData/tree/6428f0c213737478aee09300c9566741dc6ec13a/data/test) and the parquet file from [WebAttack-CVSSMetrics](https://huggingface.co/datasets/chYassine/WebAttack-CVSSMetrics/tree/69caf7e24e82d0ba13cff1503fdd876b647e5258/data). Prefix each of these three parquet filenames with audit-. MicroData includes synthetic examples and sources related to training. The CVSS dataset has missing labels. Only parsable request targets were scored. Excluded requests remain in the row counts. No raw inputs are included.

```powershell
python ml/replay_classifier.py $DatasetFolder
python ml/standalone_sessions.py $DatasetFolder
```

Use the [aggregate report](detector-replay.json) to compare counts. These programs never publish a model. Automatic alerts require both classes in reviewed time-separated and independent evaluations with request labels and genuine session boundaries. Negative-only sessions and unrelated attack records cannot be combined into a passing release.
