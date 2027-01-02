# ML evaluation before deployment

The [sequence experiment](QUALITY-V16.md) tests recent activity on two logs.
See the [v15 offline validation report](QUALITY-V15.md) for new heldout data,
false positives, limitations and reproducible candidate tests.

## Evaluate the model installed on Railway

The operator may evaluate the existing URL-GBT-2 weights without installing
scikit-learn or loading a pickle on the cloud host. The ordinary deployment
remains advisory. No score from the advisory UI is sent to the alert queue.

Combine complete reviewed application-session exports from independent sites
in a private JSONL file. Confirm the sites and time windows were not used to
develop the classifier. Review the session boundaries, labels and scope before
evaluating. The software can check provenance fields and repeated identifiers
but cannot verify a reviewer's judgment or detect a relabeled fixture.

```powershell
python ml/validate_frozen.py reviewed.jsonl private-report --cross-dataset independent-site
```

Use a new directory for every evaluation. The earliest 60% of primary data
is reserved, with both classes required. Session overlap across temporal
splits is purged. The fixed model and threshold are checked separately on
calibration, later primary traffic and a different site. Every split needs
both request and session Wilson upper bounds at most 1% and at least 10%
recall on both attack requests and distinct attack sessions. A failed run cannot publish a model. A rejected
evaluation writes only rejected.json. Missing or malformed inputs can fail
before writing any report.

Only after verifying the source and the resulting metrics, stage with
`python ops/railway/stage.py NEW_DIRECTORY --reviewed private-report`.
The image receives aggregate metadata only. The runtime rechecks model
identity, threshold, counts and bounds. This uses the same incident and
alert deduplication as other validated models. Omit the option and redeploy
to return to advisory scoring. Never promote reports from test fixtures.

See [the 404 behavior experiment](BEHAVIOR.md) for a comparison with the live
path enumeration rule on later traffic and a separate web log.

The [paired classifier evaluation](PAIRED.md) compares two XGBoost fits, their combined release limits and the independent log audit.

The [previous detector replay](DETECTOR-REPLAY.md) tests the 74-feature candidate and the new live traffic rules. The 69-feature comparison below is historical.

See [URL-GBT-2 advisory scoring](ADVISORY.md) for the active beta model, independent checks and limitations. The following release criteria apply to automatic ML alerts.

See the [standalone URL feature comparison](STANDALONE.md) for the independent WordPress results and remaining session evidence.

Automatic ML alerts default to off. Controlled fixtures test pipeline mechanics and are not portfolio
accuracy claims.

All alert models, including the four-feature baseline, require a false-positive
upper bound of at most 1% and at least 10% recall on attack requests and attack sessions in each split.
The worker checks these limits against counts before loading the artifact.
Re-train older logistic artifacts before deployment. Calibration and evaluation
now use the same single-request calculation as the worker because batch
rounding can change a decision at the exact threshold. The beta operator
check runs an in-memory prediction in both the API and the worker. A ready
result confirms scoring works. Only independent evaluation measures quality.

Before fitting, run `python ml/check_sessions.py reviewed.jsonl --cross-dataset independent-site`
with the actual held-out source name. Exit code 1 means the counts cannot support release.
At the default 1% limit, calibration, temporal test and independent test each need at
least 381 distinct sessions containing benign requests even with zero false alarms.
Each also needs labeled attack requests. Counts alone cannot verify provenance,
independence, representativeness or model quality. The training gates still apply.

Preflight reports distinct attack sessions alongside request counts. The training
report counts a session as detected only when a labeled attack request exceeds
the threshold. A benign alert in that same session still counts toward session
false positives. Each split must meet the recall floor independently for requests
and attack sessions. Missing attack labels fail evaluation. The failed_checks
field lists failed metrics by split. The worker recomputes both recalls from
counts and rejects older reports without attack-session evidence. Reevaluate
those models with the original reviewed records before deployment.

Keep one dataset name per site across exports. Session exports include stable
hashes of the Shield site and site-scoped event IDs. Preflight and training
reject overlapping review files, repeated events and a site assigned multiple
dataset names, even for disjoint sessions or supplemental training data.
Distinct requests to the same URL are allowed. Reports include aggregate
counts without publishing these identifiers. The model does not use them as
features. Keep the exports private because the hashes link review windows.

Regenerate older Shield application-session exports with the current exporter
before training. Do not invent missing hashes. Checks cover a single Shield
site ID across captures. Separately registered copies of the same site,
related applications and public source independence still need human review.

The [CSIC corpus audit](CSIC-AUDIT.md) now records a complete 97,065-request
private-mirror diagnostic, source-normal rule-match counts and SDK observability
collisions. Its anomalous labels are not malicious ground truth, timestamps are
unestablished, and provenance/terms remain unverified. It is not model-release
evidence. No training gate was relaxed to make that corpus appear compatible.

The [CIC download audit](CIC-DOWNLOAD-AUDIT.md) records the owner's actual Monday capture and ML CSV schema/count checks. Flow labels are not request labels; compatible labeled-flow metadata and independent review remain required.

Install `ml/requirements.txt` in a dedicated training/ML-worker environment and
install `sensor-sdk`. Canonical JSONL rows require:

```json
{"path":"/search","query_redacted":"q=hello","ts":"2026-11-01T10:00:00+00:00","session_id":"pseudonymous-reviewed-session","dataset":"own-site-a","label":0}
```

Labels must be operator-reviewed 0/1 values. Do not turn rule matches into ground
truth. To prepare a sample from a permissioned site, pick the UTC window and
seed before reviewing the data. Run from the backend environment with its
database configuration. The sampler draws from received requests with equal
probability without revealing detector results to reviewers.

For the computer-hosted installation, run these commands from the Shield
checkout. The API service must be running. Open the site's dashboard and
download the site summary to find `site.id`, even before the first incident.
Place the outputs in a private directory outside the repository. The helper
runs the commands in the installed API image through Docker Compose.

```powershell
python tools/computer_review.py sample SITE_ID 2026-11-26T00:00:00+00:00 2026-11-27T00:00:00+00:00 C:\PRIVATE\review.json --size 500 --seed 17
python tools/computer_review.py measure SITE_ID C:\PRIVATE\review.json C:\PRIVATE\detection-review.json
python tools/computer_review.py export SITE_ID C:\PRIVATE\review.json dataset-name C:\PRIVATE\reviewed.jsonl
```

Label the sample before running `measure` or `export`. The helper refuses to
overwrite output. Detector breakdowns require an API image containing the
review report update.

For a directly configured backend environment, use the backend modules:

```sh
python -m app.sample_review SITE_ID 2026-11-26T00:00:00+00:00 2026-11-27T00:00:00+00:00 review.json --size 500 --seed 17
python -m app.export_training SITE_ID review.json dataset-name reviewed.jsonl --from-sample
```

Fill in each `label` in the private review file before exporting. Use `0` for
reviewed benign traffic and `1` for reviewed malicious traffic. Leave
uncertain labels as `null`, and record how many were excluded and why. The
export re-reads the selected events from the database, so complete review
before their retention deadline. Keep the original sample and document its
window, seed, and reviewer. Choose a shorter window if it exceeds the
sampler's scan limit of 250,000 requests. A representative reviewed sample is
one input to evaluation. Measuring production false positives still requires
enough independent benign requests and sessions, plus the temporal and
cross-dataset checks below.

After review, measure the findings Shield actually stored for that sample:

```sh
python -m app.measure_review SITE_ID review.json detection-review.json
```

The report contains aggregate counts and no request content. The observed
false-positive rate is the fraction of reviewed, processed benign requests
with a finding. Recall uses reviewed, processed malicious requests as its
denominator. A missing denominator produces `null`. The report counts
unreviewed requests and reviewed requests still awaiting processing
separately. Run it before the reviewed IDs expire. The
`by_rules_fingerprint` breakdown separates rates by the source SHA-256
recorded at processing time. Historical or malformed fingerprints appear
under `null`. Each group's rates still describe all findings recorded with
that rule source, including other enabled detection layers. Compare results
from known deployments and equivalent traffic. The report also groups reviewed benign requests by their
site-salted daily IP hash. A group is counted once and is flagged if any of
its reviewed benign requests had a finding. This helps reveal repeated
traffic from the same client group. Shared networks can merge clients, and
rotating hashes can split a client across days. The report prints counts,
including requests excluded from grouping, without printing hashes. The
group result describes the sample and does not replace classifier promotion
or a representative traffic evaluation.

The report also ranks matched detectors by reviewed benign matches. Each
detector counts a request once, and a request can match several detectors.
Use the counts to identify which signals contributed most often to false
alarms in this sample. The overall rate still counts each benign request
at most once. Findings without a usable detector ID still contribute to the
overall counts and are flagged separately. Detector counts include IDs and
totals, with no request identifiers or finding reasons.

If you already have independently reviewed IDs, provide a private JSON object
mapping event UUIDs to integer labels:

```sh
python -m app.export_training SITE_ID labels.json dataset-name reviewed.jsonl
```

The export reads only the requested IDs for the selected site. Missing or
duplicate IDs invalidate the batch, and an existing export is protected from
overwrite. The exporter reapplies query redaction. Keep the labels and output
private because paths and ordinary query values may still contain personal
data. Default exports are marked daily_ip_proxy and cannot validate a model.
Legacy site exports without an application session source are also rejected.

For validated training, add `--sessions session-map.json` to the export command.
Supply a private JSON object mapping exactly the reviewed event IDs to UUID4
pseudonyms for real application sessions. Give all events from the same session
the same pseudonym across the whole capture. Never include login cookies, raw
tokens or account IDs. The exporter hashes each pseudonym with the site ID.
It cannot establish whether the original grouping is correct. Review the
application's session boundaries and source independence before training.
Do not assign a new session to each request to reach the minimum count.

### Collect session evidence with SDK 0.1.7

Use a dedicated, permissioned pilot. The ordinary dashboard installation
does not expose event IDs. Install this version on the pilot server.

```sh
python -m pip install "detexis-shield @ git+https://github.com/Avinash78799/detexis-ai.git@47248f309660d9d3128e102421a7423893ea01ae#subdirectory=detexis-shield/sensor-sdk"
```

Add `expose_event_id=True` to the existing Shield middleware constructor.
Use `request.scope.get("detexis.event_id")` in FastAPI/Starlette or
`request.environ.get("detexis.event_id")` in Flask. This server-side field is
generated before dispatch and matches the event sent by that middleware.
The SDK never reads the application session. Do not put the field in a response.

At **session creation**, assign a separate random `str(uuid.uuid4())` review ID
in the server-side session store. Share the same ID across workers for the
life of that session. At each request, use the application's existing bounded,
nonblocking private audit writer to record a JSON array of the event ID and
review ID on one line. Keep one file per site. Never log cookies, account IDs,
authorization tokens or IPs. If the app lacks trustworthy session boundaries,
use only the request-level diagnostic workflow. Keep this opt-in off otherwise.

```json
["efc745be-8943-4efc-9cc8-6502ac78b631","b5b85e30-68f2-4944-81b2-02342c426112"]
["273feca2-ed5c-4008-a584-7aa03e0a2cfa","b5b85e30-68f2-4944-81b2-02342c426112"]
```

Choose closed UTC windows before review. The beta operator can run the
following from the Shield directory. Omit `--beta` for the private computer
deployment. Replace the example identifiers, dates and private paths.

```powershell
python tools/computer_review.py --beta sample SITE_ID 2026-12-21T00:00:00Z 2026-12-21T01:00:00Z C:\PRIVATE\hour.json --size 1000 --seed 17
# Open the local review page and choose hour.json. Save the completed
# download in the private folder as hour-reviewed.json.
Start-Process .\tools\review.html
python tools/computer_review.py --beta export SITE_ID C:\PRIVATE\hour-reviewed.json pilot-a C:\PRIVATE\hour.jsonl --session-log C:\PRIVATE\pairs.jsonl
```

### Review without editing JSON

Open [the local review page](../tools/review.html) from your checkout
in a trusted browser. Only open samples from your own Shield instance.
Check the site ID and closed window against your records. Compare requests
with independent application evidence. Choose Benign or Attack only when
you can justify the label. Next undecided skips a request for later.
Save draft downloads a local JSON copy you can reopen. The page keeps no
browser storage. Downloads can contain private request evidence. Confirm
the file is saved privately before closing the tab.

Download reviewed JSON becomes available once all rows have a decision.
A subsample is suitable only for diagnostics. Use a full closed window
and the separate private session log for the export above. An unresolved
request requires more evidence. Do not force labels to complete a file.

For a session export from a sample, the exporter re-reads the closed time
window and checks all reviewed rows against the original request evidence.
Leave the sample intact except for the labels. If records arrived late or
changed, repeat sampling and review before exporting. The command rejects
subsamples, unlabeled requests, missing mappings and conflicting pairs for
selected events. A direct labels-only import lacks a sample window and still
requires an independent check of coverage. If a window exceeds 1,000 events,
split it into consecutive half-open windows without gaps. Keep the dataset
name and session mapping stable. Concatenate all windows before splitting
for training. The helper selects reviewed pairs locally and sends them to the
local exporter on standard input. It never passes the log as command arguments.

Compare application counts against ingestion, including dropped events and
partial sessions at both ends of capture. A complete review of ingested events
cannot prove complete collection. Record exclusions and reject biased captures.
Keep a separate, independently reviewed source for the cross-dataset test.
Delete private mappings after the agreed review period.

The [local socket report](sdk017-socket.json) covers 150 paired requests per
scenario across three query profiles, ASGI and WSGI, with a reachable or
refusing collector. The highest per-scenario added median was 0.561 ms and
the highest p95 was 2.200 ms. The test measures SDK event ID exposure only.
It excludes the application's session store and private writer. Reproduce with
the installed wheel and `python tools/benchmark_sensor_sockets.py --expose-event-id --samples 150 --wsgi-server waitress --include-nested-profile`.

CIC-IDS2017's published CSVs are **network-flow features**, not this SDK's URL
features. They cannot be renamed into compatible inputs. Compatible request-level
records would need extraction and label alignment from the original captures;
encrypted traffic cannot yield URLs without suitable plaintext evidence. See the
[primary dataset description](https://www.unb.ca/cic/datasets/ids-2017.html).
CSIC request corpora also need provenance review and conversion to the canonical
representation. Never invent timestamps or sessions when a source lacks them.
Keep dataset licenses/citations, conversion scripts and exclusions with the data.

```sh
python ml/train.py canonical.jsonl artifacts/logistic-v1 --cross-dataset held-out-source --target-fpr 0.01
python ml/train.py canonical.jsonl artifacts/xgboost-v1 --cross-dataset held-out-source --target-fpr 0.01 --model xgboost
```

The pipeline fits on the earliest 60%, chooses a threshold on the next 20%, and
evaluates the last 20%; sessions crossing boundaries are purged. A separate named
dataset is entirely held out. Reports include empirical FPR, a Wilson 95% upper
bound, recall, alerts per 1,000 requests, session purges, exact-request overlap,
cutoffs, dataset hash, feature schema and a model version. Repeated benign URLs are
not silently removed; overlap is reported for review. Similar attack templates
and cross-corpus duplicates still require manual leakage review before claims.

The default 1% target is applied separately to request and session confidence
bounds. A session containing benign traffic contributes one trial and registers
a false positive if any benign request is flagged. The calibration threshold
must satisfy both bounds. Temporal and cross-dataset results must also satisfy
both bounds and the recall floor. Choose data, thresholds and minimum recall
before opening the final test set.

Threshold search sorts scores and counts benign values above each candidate with
binary search, preserving the runtime's strict `score > threshold` comparison,
including ties. It requires O(n log n) work rather than rescanning every record
for every score. Unequal score/label lengths, empty evaluation sets, nonbinary
labels and nonfinite/out-of-range probabilities are rejected instead of silently
truncating metrics or treating invalid scores as non-alerts.

The request-level Wilson bound assumes independent requests. The session-level
bound prevents rapid repeats in one session from counting as additional
independent session trials. Sessions within a site can still be correlated.
Public benchmark labels are not customer evidence.

Use a new artifact directory for each run. Only a validated artifact contains
`model.joblib`. After independently reviewing its report, mount it read-only in the
worker, install compatible ML dependencies, set `SHIELD_MODEL_DIR`, and restart the
worker. Never accept uploaded joblib files. Schema/load/prediction failures fall
back to rules. Training records the model file's SHA-256 in `metadata.json`.
The worker checks the request and session false-positive bounds, recall on each
evaluation split, and the digest before deserializing the verified bytes. Use
the training pipeline to regenerate older artifacts missing this evidence.
XGBoost alerts attempt SHAP reasons in raw model-output units (log
odds for its default binary objective); contributions are not causal explanations.
See [SHAP's TreeExplainer documentation](https://shap.readthedocs.io/en/latest/generated/shap.TreeExplainer.html).

For Docker, set `SHIELD_MODEL_PATH` to the absolute directory of the reviewed
artifact and add `-f docker-compose.ml.yml` to the Compose invocation. It builds
the worker with the pinned ML dependencies and mounts the artifact read-only;
the normal API and scanner images do not need ML packages. This override is
optional and is not enabled by default.
# Smaller evaluation route

Additional full-day packet downloads are no longer required from the owner.
See [SMALL-DATA-ROUTE.md](SMALL-DATA-ROUTE.md) for the retained data, candidate
compact sources and unchanged ML evidence gates. Standalone ML alerts remain disabled.

See the [offline model comparison](SOURCE-COMPARISON.md) for the CSIC and CIC results and the decision to keep both models disabled.
