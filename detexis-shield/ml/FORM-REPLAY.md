# Optional form signal and RCE replay

[SDK 0.1.6](../SENSOR.md) checks complete, uncompressed URL-encoded forms locally when enabled. The backend only gets a sensor-reported boolean flag. An authenticated sensor can report incorrect signals. The event is evidence for review and cannot establish execution. Automatic ML-only notifications remain disabled.

## Development results

We simulated a host that reads each form in full through ASGI. Actual hosts may ignore some bodies. Log ingestion and WSGI do not synthesize missing Content-Length values. The local check flagged 541 of 886 eligible RCE forms among 3,132 labeled RCE records. None of 42,502 eligible benign forms triggered. Unread bodies, other formats, larger inputs and unsupported methods do not receive this check. See [all form counts](form-replay.json).

For direct comparison we also used the 2,395 RCE requests and 72,127 benign requests with a usable projected URL from the previous replay. The URL and local signal may flag the same request. The union counts it once.

| Diagnostic | RCE flagged | Benign flagged |
| --- | ---: | ---: |
| Previous standalone model | 78 | 0 |
| Previous model or form signal | 421 | 0 |
| Supplemented model | 127 | 0 |
| Supplemented model or form signal | 464 | 0 |

The [supplement experiment](supplement-results.json) retained 307 additional unique positives after excluding projected URLs already present in the baseline partitions or MicroData test data, repeated targets and conflicting new labels. It increased MicroData XSS detections from 333 to 436 of 2,752. WAF Data recall fell from 69.37% to 65.63%. These are reused development sources. The candidate fails to establish time-separated and independent session performance. No model is published by these scripts.

Use the inputs from the [detector replay](DETECTOR-REPLAY.md) and [MicroData train shard 00005](https://huggingface.co/datasets/neuroX3/MicroData/tree/6428f0c213737478aee09300c9566741dc6ec13a/data/train), saved as fit-train-00005.parquet. Use the ML environment with the SDK installed from this checkout.

```powershell
python ml/form_replay.py $DatasetFolder
python ml/compare_supplement.py $DatasetFolder
```

The [review export](README.md) can preserve application sessions when the operator supplies a private mapping. Daily IP hashes and individual transaction IDs are unsuitable substitutes. A sufficient number of sessions alone does not establish independent ground truth.
