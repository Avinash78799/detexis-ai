# Detection review for release 2026.12.28.2

## Operating decision

Use v8 rules in monitor mode. Keep automatic ML alerts disabled.
The goal of a default false-positive rate below 1% across sites remains unverified.

## Request detection

Execution-specific findings on the reused WordPress development set increased from
216 to 715 out of 1,257 RCE-labeled transactions (17.18% to 56.88%). This counts
each transaction once even if another rule also matched. New checks look for
execution directives and shell invocations in specific request fields. An alert
does not establish that execution occurred.

On MicroData the same URL-only comparison found 335 of 2,395 RCE records with
both releases (13.99%). Neither execution detector flagged any of 72,127 benign
records. All rules together flagged seven benign records in each version.
These are projected requests, excluding opt-in form checks and missing URLs.

## Private URL handling

The strict default still flags 312 of 9,105 normal WordPress records (3.43%).
311 have a tracker-shaped page reference. When the site owner explicitly selects
feed notes for matching analytics, one remains flagged (0.011%). This is a
counterfactual replay of the setting. The original site's behavior is unknown.
There is no independently labeled SSRF sample in this WordPress comparison.
The [aggregate results](rule-quality-v8.json) include both settings for every class.

In Workspace, expand **Private analytics URLs** for the intended site.
Only select notes after verifying that the root GET handler records the
wmcTrack page reference and never fetches it. A visitor controls the request
fields. Keep the default when unsure. Notes retain evidence on the request row.
The exception excludes duplicate keys, additional URL fields, explicit ports,
loopback, link-local and non-RFC1918 hosts. Other rules continue to run.
The generic sample inspector always uses the strict default.
Restore alerts before changing the handler. Previous incidents are unchanged.

## Additional external request benchmark

[Test partition at the pinned revision](https://huggingface.co/datasets/vyykaaa/dataset-web-attack/tree/d13754ff3408c64aa0e2d73e6fabbcac4f335ddc/data)
contains 5,000 rows. Four lacked labels. 423 labeled rows could not be
projected using the HTTP parser. The advisory classifier marked 176 of
2,750 scored anomalous requests (6.4%) and zero of 1,823 normal requests.
The default rules marked 90 anomalous and zero normal requests. Only the URL
and method were used for rules. Bodies and user agents were excluded.

The paired candidate marked 267 of 427 distinct anomalous vectors and zero
of 21 distinct normal vectors after excluding feature vectors from fitting
and calibration. This is a different denominator from the advisory evaluation.
Source independence is unverified. The file lacks reviewed application session
boundaries and timestamps. Distinct vectors cannot substitute for sessions.
The [recorded results](external-http-v8.json) are ineligible for promotion.

Use the existing ML environment and pinned inputs in [PAIRED.md](PAIRED.md).
Download the test parquet at the linked revision as a private file.
Run these commands from the Shield directory. Only aggregate results are emitted.

```powershell
python ml/rule_quality.py $DatasetFolder
python ml/external_http_review.py $TestParquet $DatasetFolder
```

The release still requires reviewed data from separate sites with genuine session
boundaries, timestamps and both classes. Each evaluation split needs at least 381
benign sessions even with zero errors. No thresholds were relaxed.
