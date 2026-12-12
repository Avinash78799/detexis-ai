# Concurrent tenant HTTPS benchmark

## Recovery change passed the 6 December repeat

Maintenance now skips pending database rows when their jobs are still queued,
between dequeue and registration, or actively running. Expired jobs remain
eligible for recovery. The repeat changed only the maintenance image, with
the same API, proxy, PostgreSQL, Redis and three rules-only worker images.

| Measure | Observed |
| --- | ---: |
| Load events accepted | 300,000 |
| Load duration | 599.766 s |
| Accepted throughput | 500.195 events/s |
| Concurrent owner HTTP reads | 3,975 |
| Worst per-tenant owner-read p95 | 275.354 ms |
| Worst per-tenant ingest-batch p95 | 401.154 ms |
| Worst per-tenant processing p95 | 3.643 s |
| Largest queue observed across 23 samples | 51 jobs |
| Final pending events, failed jobs and worker restarts | 0 |

This repeat passed the unchanged 10-second processing gate. Host workload
was not controlled across runs. The workload used synthetic requests,
loopback HTTPS and separate PostgreSQL and Redis state.

Report, resource samples and cleanup evidence:
`outputs/shield-perf-current-release-1bb649e880/`.
Benchmark SHA-256: `637d4fc805ee31976716d32ddb084fd29c1805e62b44ce41ffa5411a1a333e29`.

## Host sleep interrupted the 6 December release rehearsal

The latest local images accepted 181,600 requests in the first 363 seconds.
The next checkpoint was at 1,188 seconds. Windows power events record sleep and
wake in that interval. The original load generator resumed behind schedule and
sent overdue batches. It eventually accepted all 300,000 load events, but the
120-second drain window ended with 88,100 events pending and 256 queued jobs.
The disposable fixture was removed. Keep this result as evidence of an
interrupted run. It cannot establish the release's continuous-load capacity
or its recovery from host sleep.

The benchmark now aborts before sending a batch that falls more than 15 seconds
behind schedule. Its report retains the interruption. Run capacity checks on an
awake host and use a fresh disposable fixture for every repeat.

Original report: `outputs/shield-perf-current-release-7d358465b0/benchmark.json`.
SHA-256: `8849b8b86a28ff3c7beaa6a76ee9778668205309da5681c53577f7bf0b17d7bf`.

### Uninterrupted repeat

A fresh fixture used the same deployed images and completed the full scheduled
ingest while the host stayed awake. The processing-latency gate failed.

| Measure | Observed |
| --- | ---: |
| Load events accepted | 300,000 |
| Load duration | 599.906 s |
| Accepted throughput | 500.078 events/s |
| Concurrent owner HTTP reads | 3,729 |
| Worst per-tenant owner-read p95 | 326.385 ms |
| Worst per-tenant ingest-batch p95 | 518.319 ms |
| Worst per-tenant processing p95 | 72.591 s |
| First drain snapshot | 11,550 pending events |
| Pending events and queued, active or failed jobs at finish | 0 |

Every tenant's processing p95 exceeded the 10-second gate. The queue drained
by the snapshot 37.4 seconds after ingest ended. The run stopped on the latency
assertion before reaching its final worker-restart check. Host resource samples
were unavailable, so this run does not isolate the cause of the slowdown.
The earlier passing runs remain valid evidence for their tested releases and
conditions.

Report and cleanup record: `outputs/shield-perf-current-release-58ca25c886/`.
Benchmark SHA-256: `5834dbfcc2601df0b6164ee32b0336d3c608bf2ed4351e4ed1f6b12eeab5c4f2`.

## Unified backend image, 30 November 2026

The API, all three RQ workers and maintenance now use the same locally built
image, `sha256:b63adbc4e0747d7502d4d3819c261ccd844878995acec78e66838729b902a0ed`.
The build checked 69 backend files, all six SDK 0.1.3 modules and the 13 pinned
Python dependencies against the tested checkout. Before activation, the
candidate passed the ten-minute loopback HTTPS workload in a separate stack.

| Measure | Result |
| --- | ---: |
| Load events accepted | 300,000 |
| Accepted throughput over 599.719 s | 500.234 events/s |
| Concurrent owner HTTP reads | 3,985 |
| Worst per-tenant owner-read p95 | 315.676 ms |
| Worst per-tenant ingest-batch p95 | 393.357 ms |
| Worst per-tenant processing p95 | 0.414 s |
| Final pending events and failed jobs | 0 |

The rollout verified a fresh database backup and matched database digests
before and after the change. The same scanner, proxy, Redis and PostgreSQL
containers were retained. All five upgraded containers passed their health
checks, local HTTPS was verified, and the workers remained in rules-only mode.

The raw capacity report is in private workspace output
`shield-perf-unified-backend-d7e1fbcd84/benchmark.json`. Build and activation
records are `backend-unified-20261130-build.json` and
`backend-unified-20261130-runtime.json`. A separate Chrome rehearsal with the
deployed image verified onboarding, key rotation, incident review and account
recovery. A synthetic legacy payload confirmed that the collector redacts
nested secret query values before storing the event. See
`backend-unified-20261130-browser.json`.

## Concurrent Chrome rehearsal, 30 November 2026

Four signed-in Chrome contexts used the current application images while
Shield ingested 45,000 synthetic requests over 90.069 seconds. Two contexts
used a 390 px viewport and two used 1280 px. The fixture measured elapsed time
from initiating navigation until the relevant content was visible in the DOM.
It checked page width and verified that the inbox displayed only the signed-in
owner's incidents.

| Page | p95 at 390 px | p95 at 1280 px |
| --- | ---: | ---: |
| Workspace | 1,086 ms | 1,020 ms |
| Website dashboard | 707 ms | 621 ms |
| Incident inbox | 1,107 ms | 1,170 ms |
| Sensor health | 480 ms | 450 ms |

Across 345 visits, there were no observed browser JavaScript errors. The
collector accepted 499.617 events per second, and the fixture finished with no
pending events or failed jobs. These are local scenario timings. The content
marker is a browser usability check and does not measure paint milestones,
network conditions for remote users, or accessibility with assistive tools.

The first measured attempt stopped on HTTP 502. Uvicorn uses a five-second
keep-alive timeout and Caddy's default upstream idle timeout is longer.
Caddy documents this mismatch as a possible cause of 502 responses. Both
Caddy configurations now retire idle upstream connections after two seconds.
The repeat completed and the local proxy activated the setting with its
existing certificate authority. The failed attempt and passing retry are
recorded under `outputs/shield-perf-chrome-release-9e9f3a5bd3/` and
`outputs/shield-perf-chrome-release-5b6ee4aaab/`, respectively.

## Current computer release rehearsal, 30 November 2026

The current computer release passed the established ten-minute benchmark in a
disposable, loopback-only stack. The fixture used the images from the running
computer instance, including the API with self-service canary configuration
and the three rules-only RQ workers. It used separate database and Redis state.

| Measure | Result |
| --- | ---: |
| Load events accepted | 300,000 |
| Load duration | 599.735 s |
| Accepted throughput | 500.221 events/s |
| Concurrent owner HTTP reads | 3,972 |
| Worst per-tenant owner-read p95 | 325.026 ms |
| Worst per-tenant ingest-batch p95 | 442.770 ms |
| Worst per-tenant processing p95 | 0.461 s |
| Final pending events and queued, active or failed jobs | 0 |
| Worker restarts during the run | 0 |

All four owner-isolation and duplicate-event probes passed. The regular
workspace passed its read-only readiness check during the run. Docker removed
the disposable containers, volumes and networks after the run.

The API image ID is
`sha256:c846785c485792ffdd386a5c13c9cc12319cca318072f73a726c17a0170438b5`.
The worker image ID is
`sha256:e7e4694eb127fa5e34faea6e460876b57936e9b0d23a946076499ddf503610d6`.
The raw report and cleanup evidence are in the private workspace under
`outputs/shield-perf-current-release-66b7e79883/`. The workload measured
synthetic ingestion and owner HTTP reads under loopback HTTPS. Browser
rendering, scanner load, ML inference and remote network latency are outside
these measurements.

## Workload and pass criteria

`tools/benchmark_multitenant.py` measures four synthetic owners/sites with
concurrent ingestion and authenticated owner HTTP reads through local Caddy TLS.
PostgreSQL, Redis, RQ and maintenance run normally. It does not automate a
browser, contact a monitored website, scan a domain or deliver external alerts.
It does not measure ML, SDK overhead, browser rendering or real-user adoption.

The workload distributes a total 500 events/s equally across four sites. Each
site receives the existing 80% benign-shaped, 10% honeytoken and 10% SQL-comment
profile, with 128 synthetic client hashes. Four owner clients cycle through site
lists, inboxes, sensor-health feeds, connection diagnostics, dashboards and feed
HTML, waiting 0.5 seconds after each response. Cold connections remain included.
Every owner has a distinct secure session; credentials exist in memory only.

The runner refuses arbitrary project names, public/wildcard proxy bindings,
nonempty databases and nonempty queues. It requires a fresh `shield-perf-*`
project, both loopback bindings on port 18443, explicit disposable confirmation,
and the exported public CA. It never installs trust or disables verification.
Use base + local-TLS + multitenant Compose files, never the computer-hosting
overlay. The per-run private environment file needs a fresh PostgreSQL password
and `SHIELD_PERF_IMAGE` pointing to the verified cached application image.

Before load, the same event ID is submitted in all four tenants, twice per
tenant, with a spoofed foreign site ID. Owner feeds must contain their own probe
path and no foreign probe. Cross-owner dashboard/feed/key reads must return 404.
During load, owner lists/inboxes/health feeds must contain only owned records.
After processing, foreign incident reads and triage must return 404. These are
specific runtime checks, not proof against every possible isolation defect.

Pass gates are unchanged between pilots and longer runs: no HTTP errors or
incorrect counts, aggregate accepted rate at least 99% of target, per-tenant
ingest and owner-read p95 at most 1000 ms, processing p95 at most ten seconds,
correct rule-source fingerprints, and zero pending/queued/started/failed jobs
after bounded draining. Database counts include one setup probe per site.
Reports include cold-request, maximum and per-route latency, immutable image IDs,
rule provenance, runner hash and checkpoints. Failed results are retained.

## 17 November pilot and connection fix

The original ten-second IPv4-only pilot accepted and processed all 5,000 load
events, but failed the owner-read gate: worst per-owner p95 **2215.454 ms**.
Worst ingest p95 was 292.467 ms and processing p95 5.904 s. All 5,004 rows
(including probes) were present with no wrong rule fingerprint or final backlog.
The failed report remains `outputs/multitenant-pilot-10s.json` in the task
workspace. It is not a passing result.

Four concurrent fresh `localhost` readiness connections then took 2111–2123 ms,
while reused requests took 34–62 ms. Adding an IPv6 loopback listener alongside
IPv4 reduced fresh disposable-proxy requests to 50–54 ms, retaining TLS checks.
Raw-IP HTTPS failed this diagnostic; use the documented localhost origin.
After applying the same binding fix to computer hosting, four fresh readiness
requests took 174–221 ms while the independent load fixture was running. The
existing certificate fingerprint remained unchanged. Neither diagnostic proves
application or browser performance under arbitrary deployment conditions.

The fresh thirty-second IPv6-loopback pilot passed: **15,000** load events,
**504.202 events/s**, **222** concurrent owner HTTP reads, worst per-owner p95
**124.092 ms**, worst ingest p95 **162.408 ms**, and worst processing p95
**3.723 s**. No failed jobs or final backlog remained; all 15,004 stored rows
had the expected rule-source fingerprint. Raw report:
`outputs/multitenant-ipv6-30s.json`. Short-pilot throughput includes batch
scheduling/end effects and must not be substituted for a sustained measurement.

## Single-worker sustained failure

The separate ten-minute run accepted all **300,000** load events, but failed its
120-second drain deadline. At 721.687 seconds from load start, the saved snapshot
had **2,350 pending events**, **62 queued jobs**, one started job and zero failed
jobs. Per-tenant processing p95 was **119.682–119.848 seconds**, far above the
ten-second gate. All 300,004 rows existed and processed rows had the expected
rule fingerprint. This is an overall **failure**, despite successful ingestion.
Raw report: `outputs/multitenant-full-600s.json`. No later drain is substituted
for the missed deadline. The runner now saves ingest timing/rate before draining
so a failed drain cannot omit those fields in future reports.

A sampled pending-batch read used the composite primary key and returned 50
rows in 0.811 ms. This one read plan does not establish the cost of the complete
worker transaction or prove a unique bottleneck. A fresh two-worker comparison
uses the same image, payload mix, 50-event batches and latency gates. The runner
checks the requested replica count, healthy starts, disabled ML configuration,
and each replica's immutable image; successful completion also requires healthy
workers with no restart-count increase. No two-worker result is inferred from
the single-worker measurement.

## Two-worker sustained comparison: 18 November

The fresh two-worker run **passed every gate** with the same payload profile,
batch size, four-site split and thresholds. It accepted **300,000 load events**
over 599.703 seconds: **500.248 events/s**. All 300,004 rows, including probes,
were stored and processed. Across 4,216 concurrent authenticated owner HTTP
reads, the worst tenant p95 was **205.093 ms**. Worst ingest-batch p95 was
**346.266 ms**; worst per-tenant processing p95 was **4.200091 seconds**.
Final pending events, queued/started/failed jobs and incorrect rule fingerprints
were all zero. Both workers finished healthy with zero restarts. The tenant
boundary, duplicate-event, foreign incident read and triage checks passed.

Docker Desktop reported eight CPUs and 3.744 GiB memory; other computer services
were present. The workers retained normal RQ child-process execution and timeouts.
The API/workers used immutable image
`sha256:1da9dccd198c3ce586f15a70ce02ec0715f07d30ebde5f37e03525c8b5c491be`.
ML and scanner traffic were absent. This is one synthetic HTTP/backend workload
on this host, not browser rendering, broad threat accuracy or universal capacity.

Raw private-workspace report: `outputs/multitenant-two-workers-600s-run2.json`.
Report SHA256: `063a2c92c0d096dcb5c588811272633ee6b260979348893539671f54fb8bcadf`.
Runner SHA256: `f39c62e65ee57749b42195587f3f01473a506735e501a4967da7150897a97084`.
The earlier `multitenant-two-workers-600s.json` is a retained **setup failure**:
Docker claimed requested bindings but had published no actual listener, so no
test accounts were created. Recreating only that empty fixture's proxy restored
both loopbacks. The runner and Windows helper now check actual published ports
in addition to requested bindings; neither bypasses TLS verification.

The completed fixture was stopped with its volumes and reports retained.
Computer hosting now declares and runs two healthy workers with zero restarts.
Its retained worker image is `sha256:cc657eaf75dd5a7505ba38b1f5c3c2eebd5171b3b1c9fae682b84556927ca43d`;
it predates the template/CSS update in the comparison image. CA-verified `/ready`
and `/app` returned 200, while unauthenticated `/app/api/sites` returned 401.
These read-only checks are separate from the disposable load comparison; no
load was sent into the owner's account database. Increasing replicas permits different sites to
process concurrently; the existing per-site database lock still serializes
incident/baseline transactions within each site.

## Current rule release: two-worker failure on 21 November

The version 3 application image
`sha256:0429c84028226462eb9af3c67aff0e0dba81bd4b49d1c931e5ac6b6537595ac9`
accepted all **300,000** load events over 599.734 seconds (**500.222 events/s**),
but **failed** the unchanged ten-second processing-p95 gate. Per-site processing
p95 was **33.055–33.119 seconds**. Worst ingest p95 was **421.451 ms** and worst
owner-read p95 **267.641 ms** across 4,052 owner HTTP reads. The final snapshot
contained all 300,004 rows with correct rule fingerprints and zero pending,
queued, started or failed jobs. Eventual draining does not make this a pass.

The runner stopped at the first processing-latency assertion; subsequent final
isolation/worker-health assertions did not all execute. Both workers had zero
restart counts when inspected afterward. The isolated fixture was stopped;
its database volumes and original failure report remain retained.

Private report: `outputs/shield-perf-v3-20261121/benchmark.json`.
SHA256: `51a8ce031fe7ce11567f638b22377c109b61d7a14e12b50f6c76bcb57f99080d`.
The runner hash matches the earlier successful version 2 comparison. This result
supersedes any inference that version 2's passing capacity transfers to the
current release. At this failure checkpoint, computer hosting still ran two
workers and its current capacity target was unproven.

An alternating same-host rule-only replay of the exact ten-event mixed profile
measured median cost of 0.01123 ms/event for version 2 and 0.01129 ms/event for
version 3. It excludes database work, queue waiting and RQ child-process overhead.
Retained job logs showed median execution time increasing from 0.1204 to 0.1345
seconds, and p95 from 0.2186 to 0.2932 seconds. These observations do not identify
a unique cause: co-resident host load was uncontrolled and the failed run did
not capture resource samples during load. A fresh three-worker comparison with
queue/resource observation was the next experiment; latency gates stayed fixed.

## Current rule release: three-worker pass on 21 November

The fresh three-worker instance **passed all unchanged gates** using the same
version 3 image, four tenants, payload profile and 500 events/s target. It accepted
**300,000** events over 600.187 seconds (**499.844 events/s**). All 300,004 stored
rows were processed with correct rule fingerprints. Worst processing p95 was
**5.654360 seconds**, worst tenant owner-read p95 **314.106 ms** across **3,928**
reads, and worst ingest p95 **505.908 ms**. No HTTP errors or final pending,
queued, started or failed jobs remained. Duplicate-event/foreign-tenant checks
passed; all three normal RQ workers finished healthy with zero restarts.

Maximum ingest latency was **2,417.997 ms**, despite passing the p95 gate. This
is measured bounded-workload capacity, not flawless latency or capacity for
arbitrary tenants, traffic, ML/scanner activity or browser rendering. The private
harness sampled fixture container resources and queue lengths roughly every
15 seconds; sampling itself adds overhead. Other host activity was uncontrolled,
so the comparison supports this configuration without proving a unique cause
for the earlier two-worker slowdown.

Private report: `outputs/shield-perf-v3-three-20261121/benchmark.json`.
SHA256: `b360c10cd73b257dd41e4e5a5aa0ef1dd76cd5637ebc20593e06ece0bc3bb557`.
Resource samples: `outputs/shield-perf-v3-three-20261121/resources.jsonl`.
The fixture is stopped and its volumes/evidence retained. The failed two-worker
fixture's configurations and timestamped logs were archived privately before
removing only its stopped containers and three empty networks; all four volumes
and the unchanged original failure report remain retained. No global prune ran.

Computer hosting now declares **three workers**. After a fresh private backup,
only the third worker was added; the two existing worker containers, all service
environment values, application image and full database table digests remained
unchanged. All three workers were healthy and CA-verified readiness passed.
The existing two workers each had five historical restarts; the new worker had
zero. Retained logs identify five warm shutdowns after unhealthy registration
checks on each existing worker, matching the recovery mechanism documented in
`WORKER-RECOVERY.md`. Why those registrations became unhealthy is not established;
the isolated fixture's zero-restart result must not be substituted for host history.
Private activation evidence: `outputs/three-worker-runtime-20261121.json`.

## Reproduce on a fresh disposable instance

Prepare a private environment file outside source control, choose a fresh
`shield-perf-*` project, and start only db, redis, api, worker, maintenance and
localproxy using these three Compose files. Use `--no-build --pull never --wait`
with an already verified application image. Export only the proxy's public CA
from `/data/caddy/pki/authorities/local/root.crt`; keep its keys and database
credentials private. Then run:

```powershell
python tools/benchmark_multitenant.py --project shield-perf-YOUR-RUN --ca C:\PRIVATE\perf-ca.crt --output C:\PRIVATE\perf-results.json --seconds 600 --rate 500 --confirm-disposable
```

Project suffixes must be lowercase. Use a new project/database for each run.
To compare two workers, start Compose with `--scale worker=2` and pass
`--workers 2` to the runner. The runner observes configuration; it never scales
or changes the stack itself.

Do not clear an existing database to satisfy the freshness guard. Stop the
specific fixture's containers afterward, preserving its volume/report until
review. Do not stop unrelated applications or remove computer-hosted data.
If Docker's automatic network pool is exhausted, inspect project ownership and
remove only finished disposable fixture containers/networks, preserving their
named database/CA volumes and reports. Never use a global Docker prune. The
original ten-second pilot's containers/networks were removed for this reason;
its volumes, private environment and failed report remain retained.

## 24 November capacity recheck

The 24 November release with server-side redaction sustained 500.16 accepted
events/s across 300,000 synthetic events over 599.813 seconds. Using verified
loopback HTTPS, four synthetic tenants and three workers, worst-tenant p95s
were 419 ms for ingest batches, 322 ms for owner HTTP requests, and 0.438 s
for processing. All queues drained, with zero failed jobs and zero worker
restarts. The initial fixture setup hit Docker's default subnet limit and
sent no traffic. A fresh fixture with explicit private subnets passed and
was stopped. The report is
`outputs/shield-perf-ingest-redaction-20261124-r2/benchmark.json` (SHA256
`399aa36aba98767aa45a90fe9948986175881ec7dd4474ccc55dd9c94b313437`).
This was a rules-only workload with concurrent owner HTTP reads. Browser,
scanner, ML, and real-site performance are still open.
