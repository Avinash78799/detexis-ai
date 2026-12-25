# Can recent 404 responses improve detection?

This offline experiment compares a logistic regression with Shield's existing
path enumeration rule. It addresses a specific failure of the [paired URL
classifier](PAIRED.md#logatlas-url-feature-overlap). The URL classifier missed
every individually labeled attack request in the LogAtlas replay.

**Decision on 25 December 2026** – Keep the learned detector offline. The
existing rule remains active. See the [aggregate counts](behavior-results.json).

| Evaluation traffic | Detector | Attack-labeled requests flagged | Normal requests flagged | Attack-labeled source-minutes flagged | Normal source-minutes flagged |
| --- | --- | ---: | ---: | ---: | ---: |
| Later LogAtlas | Existing rule | 664,558 / 674,844 | 0 / 479,349 | 48 | 0 |
| Later LogAtlas | Model at 0.5 | 666,370 / 674,844 | 0 / 479,349 | 49 | 0 |
| Later LogAtlas | Model at 0.67024 | 666,270 / 674,844 | 0 / 479,349 | 49 | 0 |
| External held-out sources | Existing rule | 0 / 2,749 | 0 / 7,861,007 | 0 | 0 |
| External held-out sources | Model at 0.5 | 22 / 2,749 | 86 / 7,861,007 | 3 | 32 |
| External held-out sources | Model at 0.67024 | 20 / 2,749 | 32 / 7,861,007 | 3 | 4 |

The stricter model achieved 98.73% request recall on later LogAtlas traffic,
but the 1,712 extra flags added only one previously undetected source-minute.
Of the 6,270 normal sessions, none triggered either detector. Only ten normal
requests qualified for scoring. No attack session labels were available.

On the separate web log the stricter model flagged 20 attack-labeled requests
and 32 normal requests. Although the overall normal flag rate looks small,
32 of the 52 flags were on normal labels. Only 158 of the 2,749 attack labels
met the input conditions, so even flagging every eligible request could achieve
at most 5.75% recall. Lowering this cutoff cannot meet Shield's 10% overall
request recall floor. This is a specialized detector. Evaluating a broader
classifier requires reviewed request labels and actual session boundaries.
These results cannot be combined with the URL model counts from other datasets
to claim an end-to-end detection rate.

## Reproduction

Use the private [LogAtlas and labeled web log inputs](ADVISORY.md) with the
ML requirements and pyarrow 26.0.1. Name the external archive
`zaker-labels.zip`. Run from the Shield directory.

```powershell
python ml/behavior_replay.py $DatasetFolder
```

The script checks the input digests before reading the archives. It prints
aggregate counts, writes no deployable model and never visits logged URLs.

## What the model sees

Both detectors consider only GET responses with status 404 and a qualifying
route after Shield's normal path reduction and static asset exclusions.
All other parsed requests remain in the denominator and receive no flag.
For each eligible request, the model sees four numbers within its current
UTC minute for the same host and source address.

1. The running request count capped at 64.
2. The running number of distinct qualifying paths capped at 64.
3. The ratio of those two capped counts, distinct divided by total.
4. The capped distinct count divided by one plus the seconds elapsed since
   the first qualifying response.

Counts and the rate use `log1p`. Within a second, file order breaks ties.
Only data available up to and including the current request enter the features.
Each minute contributes a total fit weight of one, shared across its requests.
The reference rule flags eligible requests from the 40th distinct path onward.
Source identifiers, labels and path text are excluded from model inputs.

## Evaluation design

- Use LogAtlas records before 27 January 2022 UTC for fitting, then calibrate
  through 2 February. Evaluate later traffic from 3 February onward. Exclude
  any normal session spanning a split. The same host or source can recur across
  dates. Earlier Shield development already used this dataset.
- The initial cutoff is the greater of 0.5 and the largest normal calibration
  score. Scores must strictly exceed the cutoff. The training data contain
  only six eligible normal source-minutes, with three more for calibration.
- The external web log has heuristic labels. Split by the first SHA-256 byte
  of the address, a zero byte and the user agent, modulo 32. Buckets 0 and 1
  saw prior development use. Bucket 2 informed the stricter cutoff, which
  also excludes the highest score of any normal bucket 2 request. Remove
  every address seen in any of those three buckets from the remaining test
  traffic, including when the user agent changes. This removed another
  544,545 requests. Seven malformed records were skipped. The threshold
  shown in the table is rounded for display. The report stores its full value.
- A source-minute is a grouping for counting related requests. It cannot
  establish a user session or an independent incident. The report separates
  extra requests in already detected bursts from entirely additional minutes.
  Source timestamps can differ from the sensor receipt times used in deployment.
