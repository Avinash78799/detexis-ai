# Detection review for release 2026.12.31.1

Install SDK 0.1.10 and restart the monitored application. The forwarding
checks run by default. The server receives fixed sensor flags. It cannot
independently validate the original header. A normal private IP does not
trigger these checks. Proxies may replace or strip the header before the
sensor runs. Leave trusted proxy settings unchanged. See [sensor privacy](../SENSOR.md).

## MicroData replay

| Split and category | v11 default | v12 default | v11 with forms | v12 with forms | Readable targets |
| --- | ---: | ---: | ---: | ---: | ---: |
| Test RCE | 468 | 959 | 728 | 1,219 | 2,395 |
| Test SSRF | 767 | 1,261 | 905 | 1,399 | 2,890 |
| Validation RCE | 457 | 989 | 740 | 1,272 | 2,434 |
| Validation SSRF | 820 | 1,299 | 993 | 1,472 | 3,009 |

The validation set also includes 791 unreadable RCE targets and 270 unreadable
SSRF targets. Counting them as missed gives 989 / 3,225 and 1,299 / 3,279 by
default. The optional form replay assumes eligible bodies are consumed.
The two new flags did not fire on any of 72,127 or 71,953 scored benign
requests. The replayed checks together still flagged 7 and 8 benign requests.
These counts exclude user-agent and historical checks. Signal counts cannot
establish actual execution or a successful fetch.

The same two development splits informed earlier releases. The header was
examined in the test split while choosing the checks. The validation split
is from the same source. Neither is independent session evidence. No model
or ML cutoff changed. Automatic ML alerts remain disabled.
See [prior ML audit](QUALITY-V11.md), [input details](QUALITY-V10.md),
[test aggregates](microdata-quality-v12.json) and [validation aggregates](validation-quality-v12.json).

Run the following in the existing ML environment.

```powershell
python ml/microdata_quality.py $DatasetFolder
python ml/microdata_quality.py $ValidationFolder
```
