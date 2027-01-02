# Detection review 2026.12.31.2

SDK 0.1.11 adds optional local cookie checks. See [privacy and limits](../SENSOR.md).
The default backend also recognizes scheme-relative local references and integer
IPv4 destinations in URL fields, plus runtime calls in explicit execution fields.
The added default cases passed focused tests. Default MicroData recall stayed flat.

| MicroData readable requests | Default | With forms | With forms and cookies | Readable | Total |
|---|---:|---:|---:|---:|---:|
| Validation RCE | 989 | 1272 | 1673 | 2434 | 3225 |
| Validation SSRF | 1299 | 1472 | 1984 | 3009 | 3279 |
| Test RCE | 959 | 1219 | 1615 | 2395 | 3132 |
| Test SSRF | 1261 | 1399 | 1867 | 2890 | 3126 |

Both splits informed development. The replay assumes eligible forms are read
completely and cookie headers reach the application. Counting unreadable targets
as misses gives 51.88% RCE and 60.51% SSRF validation recall with both options.
All replayed checks combined flagged 8/71953 and 7/72127 benign requests
respectively, unchanged with both options. This excludes user-agent and
historical checks. [WordPress results](rule-quality-v13.json) were unchanged
from v11, including 82/9105 normal requests flagged.

The [frozen advisory model](advisory-test-v13.json) alone flagged 4135/39930
readable attack requests and 0/72127 benign requests in the test split,
including just 20/2395 RCE and 6/2890 SSRF. This replay has no independently
reviewed application sessions. No promotion was attempted. The
[session criteria](QUALITY-V9.md) remain unchanged.

Use the [v12 input layout](QUALITY-V12.md). Run microdata_quality.py on both
folders, then measure_advisory.py and rule_quality.py on the test folder.
See [validation](validation-quality-v13.json) and [test](microdata-quality-v13.json).
