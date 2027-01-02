# Detection review for release 2026.12.28.3

These are development replays of public data. Both corpora informed rule design.
No result below certifies production performance. The ML model, its input contract
and thresholds are unchanged. Automatic ML alerts remain off.

## Execution detection

| Request set | v8 URL | v9 URL | v9 URL and optional form signal |
| --- | ---: | ---: | ---: |
| MicroData RCE | 335 / 2,395 | 433 / 2,395 | 622 / 2,395 |
| MicroData benign | 0 / 72,127 | 0 / 72,127 | 0 / 72,127 |
| WordPress RCE | 715 / 1,257 | 715 / 1,257 | unavailable |

The URL increase is 98 additional signals, from 13.99% to 18.08%.
Of 3,132 MicroData RCE records, 737 had no usable projected target.
Counting all 737 as misses gives 13.83% URL recall. Four benign requests
also had no usable target. Optional forms assume the application consumes
the complete eligible form. No body is transmitted. Execution is unconfirmed.
MicroData is replayed using the projected path and redacted query only for
the default column. No UA, status, actual request method or history is supplied.
The private URL rule fired on only 1 of 2,890 readable SSRF-class requests.
It covers a narrow subset of those labels. Review that limitation separately.

## False positives

The default WordPress replay flagged 82 of 9,105 normal requests (0.901%),
down from 312 (3.43%). The illustrative 95% Wilson upper endpoint is 1.12%
even assuming independent requests. Repeated traffic and tuning on this data
make that assumption optimistic. MicroData had seven benign rule hits (0.0097%).
Neither result establishes sub-1% performance for unseen sites.

The 230 changed outcomes are still recorded as private analytics notes.
Default handling recognizes a complete wmcTrack page-view or ping schema on
GET / with a simple RFC1918 page URL. Links, extra fields, duplicate keys,
ports, query strings and selected sensitive paths retain alerts. The schema
is visitor-controlled and cannot establish how a site handles a URL.
There are no independently reviewed WordPress SSRF labels in this comparison.

Choose **Workspace → Private analytics URLs → Strict** if the handler might
fetch URLs or its behavior is unknown. Previously saved strict or broader
choices remain in effect. The sample inspector stays strict. Broader notes
are appropriate only for a verified record-only tracker.

## ML evidence

[Coveo](https://github.com/coveooss/SIGIR-ecom-data-challenge) documents
almost five million shopping sessions with hashed interaction data and no
reviewed HTTP attack outcomes. The [Akshara perimeter corpus](https://www.kaggle.com/datasets/akshajtiwarii/akshara-perimeter-logs)
and [six-million-row threat corpus](https://www.kaggle.com/datasets/aryan208/cybersecurity-threat-detection-logs)
are generated. These were screened using publisher descriptions only.
Neither shopping activity nor generated security events can justify automatic
alerts. The [previous external evaluation](QUALITY-V8.md) remains applicable.

The frozen validator needs operator-reviewed application sessions from at least
two independent sites, with both classes and timestamps. Calibration, temporal
and external partitions must each meet a 95% Wilson upper bound of 1% for
requests and benign sessions and at least 10% request recall. Even at zero
errors each needs 381 benign sessions after overlap removal.

## Reproduce

Use the [existing ML inputs](PAIRED.md) and [WordPress source](https://zenodo.org/records/21872151).
Run from the Shield directory. The v8 baseline is commit 8e0a7dd with the
same MicroData driver. The outputs contain aggregate counts only.

```powershell
python ml/microdata_quality.py $DatasetFolder
python ml/rule_quality.py $DatasetFolder
```

See [MicroData counts](microdata-quality-v9.json) and [WordPress counts](rule-quality-v9.json).
