# Sequence experiment 16

This offline XGBoost experiment measures how much activity in a single
UTC minute can tell us about the current request. It excludes verdicts,
labels, identities, URL text and session identifiers from the predictors.
It runs separately from the deployed rules and the [v15 URL model](QUALITY-V15.md).

## Release decision

Keep both candidates offline. In the second experiment only 298 of
40,135 flagged requests in the separate web log carried attack labels
(0.74% precision against those labels). The request recall floor and
request false-positive target alone are inadequate for automatic alerts.

| Training | Test | Attack requests hit | Normal requests hit | Attack client-minutes hit | Normal client-minutes hit |
| --- | --- | ---: | ---: | ---: | ---: |
| Earlier LogAtlas | Later LogAtlas | 674,755 / 674,844 | 8 / 479,349 | 51 / 54 | 1 / 54,625 |
| Earlier LogAtlas | Zaker | 352 / 2,956 | 140,182 / 9,279,228 | 18 / 1,488 | 12,626 / 690,221 |
| Plus shop | Later LogAtlas | 674,629 / 674,844 | 2 / 479,349 | 50 / 54 | 1 / 54,625 |
| Plus shop | Zaker | 298 / 2,956 | 39,837 / 9,279,228 | 12 / 1,488 | 2,033 / 690,221 |

Both variants flagged one of 6,270 normal HTTP sessions in later LogAtlas.
The 0.43% Zaker request false-positive rate in the shop variant accompanies
10.08% request recall but only 0.81% attack client-minute coverage.
These are separate offline models. Do not add their counts to v15 or
claim these figures for the deployed sensor.

## Method

For each source at a site, order requests by timestamp. Retain file order
for ties. At each request measure the following on the prefix ending there.

- Requests, distinct lowercased paths, HTTP errors, POST requests, static
  assets and requests containing a query, each capped at 128.
- Seconds since the previous and first request, capped at 15 and 30.
- Current response class and POST, asset and query indicators.

The fixed-minute reset is an approximation. A shared address may group
unrelated clients. New addresses, clock boundaries and out-of-order arrivals
can hide sequences. An HTTP success code alone cannot prove a successful login.

Inputs are pinned in [the earlier experiment](behavior-results.json).
Train on LogAtlas before 27 January 2022 UTC. Use the following seven
days to set the cutoff to the greater of 0.5 and the highest benign
calibration score. Test from 3 February onward. Exclude any session
crossing a split. Score the entire separate Zaker log without fitting
or selecting a threshold on it. Previous Shield experiments have studied
both sources. The second log has heuristic labels and no application
sessions. Treat this as development evidence.

A minute with both labels contributes once to each label's minute count.
Only a flag on the corresponding class counts toward minutes hit.
A burst can generate thousands of correlated requests. Wilson request
intervals are descriptive and do not establish independence. LogAtlas
provides normal session rows but individual attack records. Neither
dataset supplies the reviewed cross-site session evidence required
for automatic alerts.

## Robustness experiment

The [first run](v16-results.json) used only early LogAtlas for training.
The [second run](v16-shop.json) added 159,085 requests from the
[shop log](https://zenodo.org/records/18895701) as weak negative examples.
These requests include unknown traffic. They are excluded from calibration
and from all test denominators. This variant was proposed after seeing the
first run. Zaker remains separate from fitting but its aggregate results
influenced the choice of experiment. A fresh site is needed to confirm any
improvement.

## Reproduction

Use the [same private inputs and offline environment](BEHAVIOR.md).
Set PYTHONPATH to include ml, backend, sensor-sdk and PyArrow. Run from
detexis-shield with sufficient temporary space for coarse feature records.

```powershell
python -m unittest check_v16
python ml/sequence_v16.py $DatasetFolder $AggregateJson
python ml/sequence_shop.py $DatasetFolder $ShopAggregateJson
```

The command verifies the five input digests and creates temporary binary
partitions. Source and path keys use a new random secret per run. Partition
counts and record lengths are verified before fitting. The temporary files
are removed on normal exit. Only aggregate results are written to the chosen
file. Do not deploy this model or treat its raw scores as probability estimates.
