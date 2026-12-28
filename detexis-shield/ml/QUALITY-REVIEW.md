# Detection quality review, 28 December 2026

## Release decision

Ship monitor-only rule release 2026.12.28.1. Withhold automatic ML alerts.
The independent validation requirements remain unchanged. These offline
replays evaluate selected datasets and do not predict performance on a new site.

## Matched WordPress replay

The same 27,666 deduplicated transactions were replayed under rules 6 and 7.
The comparison counts transactions with at least one finding. Multiple rules
on one request count once. This is development data used during tuning.

| Label | Total | Rule 6 | Rule 7 |
| --- | ---: | ---: | ---: |
| Normal | 9,105 | 315 | 312 |
| SQL injection | 12,820 | 7,872 | 7,955 |
| XSS | 1,586 | 1,134 | 1,137 |
| File inclusion | 1,006 | 655 | 740 |
| Brute force | 1,892 | 1,741 | 1,741 |
| Remote code execution | 1,257 | 226 | 226 |

[Per-rule counts](rule-quality-v7.json) distinguish class-specific evidence.
735 file-inclusion records matched traversal. Only 216 RCE records matched
execution rules (17.18%). Ten others matched XSS. All 312 remaining normal
flags were private URL parameters. A private destination can be an ordinary
internal link or a sensitive server-side fetch. Without trusted application
context, disabling these warnings would remove coverage. The overall normal
flag rate fell from 3.46% to 3.43%, still above the 1% target.

The release keeps code context and calls in the same field, tightens filename
and markup boundaries, recognizes additional SQL and encoded traversal syntax,
and uses consistent login paths for both counting and evaluation. The original
syntax feature function stays frozen for model compatibility. All 16 web rule
families have regression fixtures. Sign-in tests cover all 16 combinations of
four risk signals plus duplicate flags and failed responses. Scanner, malware,
sensor, anomaly, alert and Bug Hunter tests check software behavior. Real-world
recall for these categories has not been established.

## ML evaluation

- The installed URL-GBT-2 advisory model scored 1,369,405 requests in 17,737
  normal LogAtlas HTTP sessions with zero alerts. It missed all 1,369,544
  scored individual attack records. These records lack attack session boundaries.
- The paired candidate flagged 6,724 of 9,633 WAF positives with 4 of 35,484
  normal requests flagged. MicroData results were 128 of 2,395 RCE and 437
  of 2,752 XSS records. These are reused development sets.
- SR-BH produced 252,398 of 382,163 attack detections and 10 of 399,190
  normal flags. 126,003 ambiguous rows were excluded and 459 were unscored.
  One of 22 login groups with normal traffic was flagged. The 95% upper
  bound is 21.8%. Cookie groups cannot establish independent sessions.

Approval still needs independently reviewed application session telemetry
from separate sites, time-separated evaluation and labeled attacks. At zero
false alarms, 381 normal sessions per evaluation split are needed for the
1% Wilson upper bound. The existing 10% minimum recall gate is only a floor.
The higher 90% engineering goal remains unmet. No model or cutoff was promoted.

## Reproduction

Use the pinned inputs described in [the replay guide](DETECTOR-REPLAY.md)
and [paired evaluation](PAIRED.md). Run from the Shield directory in the ML
environment. The comparison baseline is commit 6795be2 with the same replay
driver. No requests are sent to the sites in the archived logs.

```powershell
python ml/rule_quality.py $DatasetFolder
python ml/evaluate_sessions.py $DatasetFolder
python ml/paired_replay.py $DatasetFolder
python ml/srbh_replay.py $DatasetFolder
```
