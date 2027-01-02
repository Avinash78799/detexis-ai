# Pending-event and duplicate-delivery rehearsal

## Shared scan and event queue, 10 December 2026

A restored fixture filled the shared Redis queue to 256 jobs. The HTTPS
owner endpoint accepted a verified site's scan request and PostgreSQL
kept it pending. Repeated scheduling passes respected the cap. After
one slot was freed, maintenance published exactly one job for that
scan. Repeating the owner's request returned the same scan ID. The
test used PostgreSQL and Redis with synthetic data and made no outbound
scan requests.

## Five-minute worker outage, 7 December 2026 UTC

Four synthetic sites submitted 150,000 events in 300.009 seconds with all
workers stopped. PostgreSQL and Redis stayed available. Ingest durably accepted
all events and deferred initial queue delivery for 134,000. The Redis waiting
queue reached its 256-job cap. PostgreSQL event table and index storage grew
from 57,344 bytes to 100,458,496 bytes during the outage and reached
167,657,472 bytes after processing. The Redis job cap bounds waiting jobs
while PostgreSQL stores the accepted events.

With traffic stopped, three normal RQ workers and maintenance cleared the
backlog 197.657 seconds after worker startup was requested. Each site finished
with 37,500 processed events. The baseline counted exactly 150,000 events, and
pending, waiting, started and failed counts were all zero. Unpublished fixture
services were stopped afterward. This measured one synthetic payload mix and
does not establish a storage ceiling or an outage tolerance for larger loads.
Report: `outputs/shield-perf-prolonged-outage-20261207/report.json`.

## Simultaneous dependency stop and restart, 24 November 2026

An unpublished fixture ran `ace3f7542672437eec6ee66301ae750f11086091`.
It committed 100 synthetic events, then stopped PostgreSQL and Redis while
leaving the API running. Container-local HTTP liveness stayed at 200. Readiness
and ingest returned 503, and ingest returned a generic response with a
two-second retry delay. The same checks passed after PostgreSQL returned while
Redis was still offline.

Once Redis returned, readiness passed in the same API container. The checker
resent the previously refused event twice. Shield accepted it once and
reported the second submission as a duplicate. Three workers finished the
100 original events and the retried event. The final baseline count was 101,
with zero pending, waiting, running or failed jobs. The fixture containers
were stopped after the checks. Private evidence is in
`outputs/shield-perf-dependency-outage-20261124/report.json`.

This check covers graceful dependency stops and an explicit HTTP retry. It
does not establish SDK buffer behavior during a long dependency outage or
recovery from disk loss.

## Worker recovery with ongoing traffic, 24 November 2026

Four synthetic sites sent 120,000 events through the same paced ASGI driver
over four minutes. The release was `812c8767180a0e266b18ce54eda4cbd1a72bbbed`.
The first two minutes ran without workers. Three workers then started while
the driver continued at roughly 500 events per second for another two minutes.
The waiting queue peaked at 256 jobs across both windows. Ingest reported
47,975 deferred events during the outage and 2,350 during recovery.

The first sample with all 60,000 outage events processed arrived 111.6 seconds
into the overlap window, while newer events were still being accepted. All
120,000 events finished, with 30,000 processed per site, matching baseline
counters and zero pending or failed jobs at the end. The stack ran real
PostgreSQL, Redis and RQ on unpublished networks and was stopped afterward.
Private evidence is in `outputs/shield-perf-mixed-outage-20261124/report.json`.

## Timed worker outage, 24 November 2026

Fresh unpublished PostgreSQL, Redis, API and maintenance containers ran the
recovery cadence release `812c8767180a0e266b18ce54eda4cbd1a72bbbed`. With no
workers running, four synthetic sites sent 60,000 events over 120.002 seconds
through the ASGI ingest API. Ingest deferred 47,750 events and the maximum
waiting depth was 256 jobs. All 60,000 events were pending when ingest ended.

After requesting startup of three normal RQ workers, the first sample with
empty pending, waiting and started counts arrived 86.547 seconds later.
Each tenant finished with 15,000 processed events and the baseline count was
60,000. No job failures were observed. All fixture containers were stopped.

This was a worker outage with the database, Redis and maintenance available.
The driver stopped sending events before the workers started. The separate
rehearsal above captures recovery with incoming traffic. Private evidence is in
`outputs/shield-perf-timed-outage-20261124/report.json`.

## Saturation rehearsal, 24 November 2026

The backpressure release `6cfa202cb516c225f8b895973bb040cfc54650ef` was
rehearsed with a fresh PostgreSQL database, Redis and the application image on
unpublished Docker networks. Four synthetic sites sent 320 batches with ten
events each while workers were offline. Shield accepted all 3,200 events and
reported 640 as deferred. The waiting list stayed at 256 jobs through 41
simulated recovery passes. After an RQ burst worker drained the original jobs,
maintenance recovery published the deferred rows and another burst finished
them. Each site finished with 800 processed events. The final pending, waiting,
running and failed counts were zero, and the baseline count totaled 3,200.
The drain and recovery phase took 25.761 seconds on this host.

Recovery passes ran back to back. This rehearsal verifies saturation behavior
and catch-up but does not measure any specific outage duration, external latency,
or Redis becoming unavailable. The first setup was rejected because the fixture
omitted the Compose layer that defines its optional proxy. The corrected retry
did not start the proxy. Private evidence is in
`outputs/shield-perf-queue-bound-20261124-r2/report.json`.

A separate one-minute CA-verified HTTPS loopback run exercised normal ingest
and owner reads with three workers. It accepted 30,000 events at 502.35/s.
The highest tenant p95s were 456.4 ms for ingest batches, 294.5 ms for owner
reads and 0.409 s for processing. Pending, waiting, running and failed counts
were all zero at the end. This is a short regression check on this candidate.
The raw report is `outputs/shield-perf-queue-capacity-20261124/benchmark.json`.

## Redis loss and duplicate delivery, 18 November 2026

On 18 November 2026, a new isolated database was restored from the completed
four-site fixture's private host-copy backup. Complete-row fingerprints matched
the original 300,004-event source. A fresh unpublished Redis service and the
retained application image ran on the fixture's internal Docker control network.
The owner database was untouched; original fixture rows matched afterward.

`tools/check_restored_queue.py` exercises actual FastAPI ASGI ingestion, real
PostgreSQL/Redis and the normal `rq.worker.Worker` with forked jobs and timeouts.
It uses the same database fork protection as `app.run_worker`. It does not run
maintenance or external notification delivery. External HTTP/TLS, service cutover,
crash-mid-transaction, scanner and ML acceptance are outside this check.

## Result

Four synthetic sites each submitted 100 events through `/v1/events` with fresh
test-only sensor keys. Every batch returned 202 with 100 accepted events and
successful enqueue. Erasing only the dedicated Redis database lost four jobs;
the 400 committed pending PostgreSQL rows remained unchanged.

Two `recover_pending` calls before processing each rediscovered 400 rows and
produced eight jobs, intentionally including duplicates. Normal RQ workers
drained them. Four further jobs replayed those same IDs. Finally, retrying all
400 events through ingestion reported duplicates without enqueueing new work.

| State | Before traffic | After API acceptance | After recovery and retries |
| --- | ---: | ---: | ---: |
| Stored events | 300,004 | 300,404 | 300,404 |
| Pending events | 0 | 400 | 0 |
| Incidents | 1,536 | 1,536 | 1,540 |
| Incident event-count sum | 60,000 | 60,000 | 60,080 |
| Alert records | 1,536 | 1,536 | 1,540 |
| Hourly baseline count sum | 300,004 | 300,004 | 300,404 |

Each tenant had exactly 20 findings among 100 new events, with expected rule
fingerprints. Complete-row digests of incidents, alerts and hourly buckets were
unchanged by duplicate job delivery. Final pending/queued/started/failed counts
were zero; recovery returned zero. All rehearsal containers were stopped and
private reports/databases retained.

Application image: `sha256:1da9dccd198c3ce586f15a70ce02ec0715f07d30ebde5f37e03525c8b5c491be`.
Measured checker SHA256: `d2bd55091f269991acd806ab0f7c4214418d4462f90dd5a963bab562c4eea3df`.
Private report: `outputs/queue-replay-9e6def0fff87/report.json`, SHA256
`3f3f093aaab313a2f984483bdb5a041055474133d94f7064b09028791312a0c5`.

The earlier `outputs/queue-replay-7bcb0f68ce0a/report.json` is a retained setup
failure: Redis tried `chown` after capabilities were dropped. The successful
fixture started Redis directly as UID/GID 10001 with a matching tmpfs. No replay
assertions were reached in that failed setup attempt.

## Repeat on an isolated copy

Use `BACKUP-RESTORE.md` to restore a stopped synthetic four-site `.example`
fixture at schema 0009 into a **new** `shield_restore_*_replay` database. Preserve
source fingerprints. Never repoint or reset a live database.

Create fresh `shield-replay-redis-<hex>` Redis on that fixture's internal control
network, with no host ports or persistence. Use a non-root UID and matching-UID
tmpfs when dropping capabilities. Do not use computer-hosting Redis or an
existing queue: the checker intentionally calls `FLUSHDB` on this test service.

Prepare a private env file: `DATABASE_URL` for the new replay database on host
`db`, `REDIS_URL=redis://shield-replay-redis-<hex>:6379/0`, `PYTHONPATH=/srv`,
empty `SHIELD_MODEL_DIR` and `SHIELD_ALERT_TARGETS={}`. Keep the fixture's saved
database password private and unchanged. Target guards reject ordinary database
names, other database hosts and Redis names.

Mount the checker read-only into the retained verified application image and
run `python /check_restored_queue.py` on that internal network. Use a read-only
root filesystem, writable `/tmp` tmpfs, no host ports, all capabilities dropped
and `no-new-privileges`. Capture JSON privately; stop only rehearsal containers
afterward, preserving databases and reports.

## Limits

The original rehearsal measured idempotency before backpressure was added.
Event publishers now check the shared RQ waiting list and stop publishing when
it reaches 256 jobs. This applies to ingest and recovery. A transaction prevents
concurrent event publishers from using the same final slot. The scanner has its
own publishing policy. PostgreSQL still commits authenticated events, and ingest
reports `queued: false` when the queue is full, there is repeated publishing
contention, or Redis rejects the publish after the commit.

Maintenance checks for pending events roughly every five seconds, up to 4,000
rows per pass. Requests must have been received more than 15 seconds earlier
to give normal queue delivery time to finish. The full maintenance cycle still
runs roughly once a minute. Recovery may enqueue duplicate jobs when space is
available, and larger backlogs can take multiple passes to clear. Redis loss resets throttle
counters and short-term request/login windows. Pending recovery cannot recreate
those windows or guarantee identical behavioral findings. External delivery,
live database switching and off-device disaster recovery remain separate gates.
