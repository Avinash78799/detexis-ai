# Detection and deployment review for release 2026.12.30.1

## Offline request replay

| Signal | Previous | Current | Readable targets |
| --- | ---: | ---: | ---: |
| MicroData test SSRF | 1 | 767 | 2,890 |
| MicroData validation SSRF | 1 | 820 | 3,009 |
| MicroData test RCE | 433 | 468 | 2,395 |
| MicroData validation RCE | 427 | 457 | 2,434 |
| WordPress RCE | 715 | 723 | 1,257 |

The previous release is 1fbe77f. For SSRF we count only private destination
findings. Execution includes command injection and code execution probes.
Only URL-based inputs are scored in MicroData. Both splits were examined in
development and do not establish cross-site performance. Of 3,279 SSRF and
3,225 RCE validation records, 270 and 791 respectively lacked usable targets.
Counting those as misses yields 25.01% and 14.17% recall. Optional form
inspection would raise execution detections to 666 of 2,434 readable records
if the host reads each eligible form. No traffic was sent to recorded URLs.

Across all URL rules there were 7 / 72,127 and 8 / 71,953 benign flags,
unchanged from v9. Neither new detector triggered on benign MicroData.
WordPress stayed at 82 / 9,105 normal requests (0.901%). Its illustrative
95% Wilson upper endpoint remains 1.12%. Keep Strict analytics alerts
if a site might fetch submitted page references. Query and path evidence
cannot establish server-side behavior. Use server-side outbound controls
as described in the [OWASP SSRF guide](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html).

## Frozen advisory classifier

URL-GBT-2 flagged 4,207 of 39,999 readable attack-family requests on the
validation split. Of those, 1,026 had no URL-rule hit. It flagged zero
of 71,953 benign requests. Standalone RCE and SSRF counts were only 12
and 6 respectively. These requests have no reviewed application-session
boundaries across independent sites. Automatic alerts remain disabled.
See [release criteria](QUALITY-V9.md) and [per-family counts](advisory-validation-v10.json).

## Reproduction

Use the [pinned development inputs](DETECTOR-REPLAY.md). Save the two
[validation files](https://huggingface.co/datasets/neuroX3/MicroData/tree/6428f0c213737478aee09300c9566741dc6ec13a/data/validation)
in a separate folder as audit-test-00000.parquet and audit-test-00001.parquet.
Expected SHA-256 digests in order

- b68b89ba52c48a3f7803f3969b4c7d6527d5fcee2b4aaf836e140bc88ce8ee30
- c593052fe75bf765fc3d192916c2bf3b9cc29394f3808b1c8a0d701eeca5378e

```powershell
python ml/microdata_quality.py $DatasetFolder
python ml/microdata_quality.py $ValidationFolder
python ml/rule_quality.py $DatasetFolder
python ml/measure_advisory.py $ValidationFolder
```
