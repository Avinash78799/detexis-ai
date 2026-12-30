# Form inspection and model review for release 2026.12.30.2

SDK 0.1.9 extends the optional URL-encoded form inspection in ASGI and WSGI.
Upgrade the sensor, explicitly set `inspect_forms=True` on the middleware
and restart to use it. Existing opt-in installations receive the extra
private destination signal on upgrade. Review this telemetry change before
upgrading. The default remains off. A signal establishes neither execution
nor a successful server-side fetch.

## Development replay

The [v10 comparison](QUALITY-V10.md) describes the data and denominators.
With forms enabled the replay assumes complete eligible forms are read.
The default URL-only numbers were unchanged.

| MicroData split and family | URL only | v10 with forms | v11 with forms | Readable targets |
| --- | ---: | ---: | ---: | ---: |
| Test RCE | 468 | 657 | 728 | 2,395 |
| Test SSRF | 767 | 767 | 905 | 2,890 |
| Validation RCE | 457 | 666 | 740 | 2,434 |
| Validation SSRF | 820 | 820 | 993 | 3,009 |

The validation split also contained 791 unreadable RCE targets and 270
unreadable SSRF targets. Treating these as misses yields 740 / 3,225 and
993 / 3,279 with forms. There were zero additional flags among 42,502
eligible benign test forms and 42,481 eligible benign validation forms.
All rules combined still flagged 7 / 72,127 and 8 / 71,953 respectively.
These are reused public development sets. Production recall and false
positive rates remain unknown. See [test](microdata-quality-v11.json),
[validation](validation-quality-v11.json) and [WordPress](rule-quality-v11.json).

## Independent source screening

The local copy of [SOC-MLD](https://zenodo.org/records/23097106) contains
198,122 HTTP log rows and 6,600 scenario labels. The frozen URL-GBT-2 model
scored 198,082 requests and flagged 2,120. The labels lack request IDs
and application session IDs. The published 58 normal time groups would
also fall short of the 381 benign sessions needed per evaluation partition
even at zero errors. Matching nearby timestamps cannot establish request
ground truth. The [audit](soc-session-audit.json) leaves recall and false
positive rate undefined. No data from this source was used for training.
Automatic ML-only alerts remain disabled. The frozen validator still needs
reviewed requests with timestamps, both classes and application sessions
from separate sites. No acceptance criteria were changed.

Run with the [existing input layout](QUALITY-V10.md) in the ML environment.

```powershell
python ml/microdata_quality.py $DatasetFolder
python ml/microdata_quality.py $ValidationFolder
python ml/rule_quality.py $DatasetFolder
python ml/soc_session_audit.py "$DatasetFolder/zen-23097106"
```
