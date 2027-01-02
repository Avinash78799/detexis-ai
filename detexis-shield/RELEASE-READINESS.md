# Release readiness

## Public release, 1 January 2027

The landing page is at [detexis-shield.netlify.app](https://detexis-shield.netlify.app/).
The hosted account workspace is at
[shield-web-production-5ef01a1c.up.railway.app](https://shield-web-production-5ef01a1c.up.railway.app/app).
Self-service signup is enabled. The release procedure checked readiness,
account creation without an invitation, site setup, sensor event processing,
rule incident creation, in-app alert, review, export, queue drain, deletion of
the temporary test account, and rejection of its removed session and key. It
then published the landing page and checked the signup links. These checks
cover the exercised paths and do not certify security or uptime.

### Remaining service limits

- Railway Free has usage limits, services can sleep, and deployment work can be
  paused during busy periods. A deployment pause delayed the public release for
  several hours. The active billing tier was not verifiable during this review.
  A successful release does not create an uptime guarantee.
- Email is not verified and email password reset is unavailable. Owners must
  retain their recovery code.
- Request monitoring requires an installed FastAPI, Starlette or Flask sensor.
  A static site can be scanned after ownership verification but does not send
  continuous request activity.
- Detection is monitor-only. Rule and correlation alerts are active. ML scores
  remain advisory until independent session validation passes.
- Hosted malware scanning requires a configured provider or operator scanner.
  A browser hash match only confirms an exact known signature.
- The production acceptance used synthetic data and deleted its workspace.
  It does not claim real customers or YatraAI monitoring.

## 24 December 2026 historical snapshot

The [invite-only beta](BETA-DEPLOYMENT.md) runs separately from the original
loopback installation. The public workspace depends on the hosting computer.
The original local stack was stopped when checked. Its YatraAI record has
no scan history. An isolated run of the installed verification handler accepted
the published HTTPS file against that record's current challenge. The proof
also matched the 14 December database backup. This read-only check did not
write a verification timestamp, enroll a beta account or perform a site scan.
No replacement proof is needed while the challenge and published file match.

ML scoring is advisory. Automatic ML-only alerts still need independent session
validation. See [ML evaluation](ml/README.md) for the release criteria.

## 14 December 2026 snapshot

**Local release verified.** Open the [workspace](https://localhost:8443/app)
on the hosting computer. On 12 December, a Flask sensor sent an ordinary request
and a canary request to the installed stack using a synthetic account. The host
returned 200 and 404 respectively. The owner saw the incident after 4.22 seconds,
saved a review note and read it back. Deleting the account revoked its sensor key.

In a fresh Chrome profile at 390 pixels wide, a synthetic owner registered,
dismissed the recovery code with the keyboard, signed out and recovered access.
Shield rotated the code. Account deletion returned the browser to sign-in, and
replaying its last session cookie returned HTTP 401. These checks used trusted
loopback HTTPS, PostgreSQL and Redis. The local Python suite passed 596 tests
with eight skipped, and all 61 JavaScript tests passed.

An accessibility audit of the installed workspace used Chrome at 390 and
1280 pixels. Across 20 page and viewport combinations, the automated
WCAG 2.2 A and AA checks reported 32 rule matches before the fixes and zero
afterward. The update enlarged disclosure controls, made the SDK examples
keyboard-scrollable and served a complete titled page on direct owner-feed
navigation. HTMX still receives the feed fragment. Keyboard checks exercised
the recovery panel, horizontal command scrolling and feed refresh. The lowest
measured contrast for dashboard summary text was 5.05:1 across the gradient
stops.
Raw results are in `outputs/shield-accessibility/before.json` and
`outputs/shield-accessibility/after.json`. [axe-core rules and scope](https://github.com/dequelabs/axe-core/blob/develop/doc/API.md)

On 13 December, a separate Chrome window on the hosting computer exercised the
installed release with NVDA 2026.3.2. NVDA announced all eleven checked labels
across sign-in, website onboarding, ownership proof, the SDK guide, and review of
a synthetic incident. Creating a website moved focus to its credentials heading.
Opening the incident moved focus to its detail heading. The fixture account
was then removed. This check covers selected Chrome and NVDA workflows.
Other browser and assistive-technology combinations still need coverage.
Local results are in `outputs/shield-accessibility/nvda-audit/result.json`.

The website card now downloads the ownership proof as `detexis-shield.txt`.
Chrome at 390 pixels verified keyboard download and exact file contents over
trusted local HTTPS. All five jobs in the corresponding pull-request run
passed, including the separate-runner synthetic backup restore.
[GitHub Actions results](https://github.com/Avinash78799/detexis-ai/actions/runs/49127499875)

Static-site owners can choose **Domain scans only** at enrollment. Shield opens
ownership verification without issuing sensor credentials. On the installed
release, Chrome at 390 pixels checked focus on the verification control,
generation of a downloadable proof, refusal to scan an unverified site, and
optional later creation of a sensor key and salt. The test key authenticated
successfully and the synthetic account was removed.
Local results are in `outputs/shield-scan-only/browser-result.json`.

The computer runs the 13 December PostgreSQL, Redis, Caddy and ClamAV patch
builds. A fresh backup restored on the candidate database before activation.
PostgreSQL table checksums, service mounts and trusted HTTPS passed after
activation. The queue was empty after a synthetic SDK smoke test produced an
incident in 4.11 seconds and revoked the fixture's key on account deletion.
ClamAV 1.4.7 reported signature database 28210 dated 13 December.

Re-exporting the local HTTPS certificate now starts the installed proxy in
place. The Windows helper tests cover an existing proxy and first setup. A live
check preserved the Caddy image, container and start time, exported a root
matching the previous copy, and verified the localhost certificate chain using
that exported root. API, scanner, malware engine and three workers passed the
readiness checks. Local evidence: `outputs/patch-rebuild-20261213/services-activation.json`
and `outputs/release-owner-check-20261213-patched-services.json`.

On 14 December, a disposable stack rebuilt the API, scanner, worker and
maintenance images through the standard update command. The existing patched
PostgreSQL, Redis and Caddy containers retained their images and start times.
The optional ClamAV container was also preserved. The Caddy root matched before
and after the rebuild. The original HTTPS session, sensor key and Redis marker
still worked after the update. The rehearsal used synthetic data and cached
application base images. Evidence: `outputs/shield-update-fixture-01bf1187/result.json`.

Trivy's 11 December advisory database returned zero high or critical OS matches
for the four updated Alpine images. The API and scanner images each had 47 high
matches with no listed fix and zero critical matches. The scans covered OS
packages. The advisory database could not be refreshed for the 13 December
rebuilds. Local scan reports are in `outputs/patch-rebuild-20261213`.

**Open before a real-user release.** The installed service runs on loopback.
YatraAI is the permitted scan-only pilot. Its HTTPS verification file returned
404 on 13 December, so the scan remains pending publication. Remote SDK
onboarding needs a reachable Shield installation and a participating backend.
Recovery from a backup held off this computer still needs a destination and
rehearsal. The request classifier stays disabled until independently labeled
requests support a false-positive estimate. Additional accessibility and
operating limits appear in the release-gate table below.

On 11 December a temporary synthetic owner on the installed HTTPS stack
connected a local Flask app through Shield's WSGI sensor. An ordinary request
returned 200 and a canary request returned 404. The worker produced an incident
visible to the owner after 5.12 seconds, and a saved review note survived a
fresh read. Deleting the synthetic account invalidated its session and sensor
key. The [Thursday capture comparison](ml/CIC-DOWNLOAD-AUDIT.md#four-thursday-windows)
also completed using bounded downloads. Request-level classifier validation
and permissioned real-site adoption remain open.

During an idle-queue restart check on 11 December, the maintenance service
handled Docker's stop signal and exited successfully in 1.14 seconds,
including Compose overhead. The normal local resume command brought the
service and all three stopped workers back on their deployed images.
HTTPS readiness passed, the queue was empty and PostgreSQL table checksums
matched. The API, database and proxy stayed running during the exercise.

24 November status check: the worktree was clean at application/tool checkpoint
`398052316dd49a95197141b39dc5c41dc90ef755`; all four jobs in
[Actions run 45236294936](https://github.com/Avinash78799/detexis-ai/actions/runs/45236294936)
passed. Docker's Linux engine pipe was unavailable during the read-only check, so
current service availability could not be verified. Earlier activation/health
records remain historical evidence, not a claim that services are running now.
No service or account was changed by this status check.

## Onboarding activation: 23 November

Commit `1498c1a8c31e113817e753c94a90593bbe8bbaa9` passed all four jobs in
[Actions run 45117433756](https://github.com/Avinash78799/detexis-ai/actions/runs/45117433756).
The installation guide now pins the tested SDK source, including the query-decoder
optimization, and explains Python's local CA bundle configuration. Ten focused
installation/decoder tests passed. A credential-free HTTPX request to local HTTPS
readiness passed using public roots plus the reviewed local root; the initial
connection refusal occurred while Docker's engine was stopped and remains a
failed check, followed by the successful check after engine restart.

After backup `outputs/computer-backups/shield-20261123T052449Z-f19bd2ee.dump`, only
the API was replaced with image
`sha256:118e368573dce3ce54e79f94719728573ac4bfd04c889a0ee8ab01c7078abe24`.
All 65 source files matched; environment and database row digests were unchanged.
Worker/maintenance containers were preserved. CA-verified readiness and the served
installation pin/CA guidance passed. Private evidence:
`outputs/onboarding-tls-runtime-20261123.json`. Cached dependencies remain; this
does not automatically upgrade already installed customer SDKs or prove a new
signed-in browser flow. The complete product goal remains open.

## Maintenance correction: 23 November

Seven-day cleanup previously removed the seventh same-hour aggregate during the
current hour, making the anomaly baseline unavailable despite complete history.
Commit `06e896559964748732ee051f1fef1ca44fa31bd7` preserves the complete boundary
hour; raw-event expiry retains its exact cutoff. Six boundary regressions cover
two sites, seven/thirty-day retention and three minute positions. All 18 focused
retention/pipeline/maintenance tests passed, followed by all four jobs in
[Actions run 45112459471](https://github.com/Avinash78799/detexis-ai/actions/runs/45112459471).

The maintenance service alone was updated after fresh private backup
`outputs/computer-backups/shield-20261123T043419Z-a7264fc1.dump`. Its image is
`sha256:135ca30dcea5dec837f96593bb40062808f7ee722587b4443424ec1fcf5cf6e9`;
all 65 application/migration files matched source. Environment and command,
API/worker container identities and all database table row digests were preserved.
Maintenance health and CA-verified HTTPS readiness passed. Cached dependencies
were retained; no migration, owner-account change or public deployment occurred.
Private evidence: `outputs/retention-boundary-runtime-20261123.json`.
This check does not establish cleanup concurrency, long-outage recovery or ML
quality. The smaller-data route remains in `ml/SMALL-DATA-ROUTE.md`; no further
full-day packet downloads are required from the owner.

## Release gates

The 10 December OS-package audit checked the local API, worker, maintenance,
scanner, Caddy, ClamAV, PostgreSQL and Redis images. Trivy found high-severity
advisories but no critical matches in the examined packages. Redis was
running on unsupported Alpine 3.21. The local instance was upgraded from
Redis 7.4.10 to 7.4.12 on Alpine 3.22.8, preserving its volume and PostgreSQL
data. The fresh PostgreSQL backup restored in isolation and local HTTPS
readiness passed. The updated Redis image returned seven high-severity OS
matches, down from ten. Remaining OS advisories need review and patching.

Debian patch candidates for the backend and scanner were rebuilt and
rescanned. Each removed the ten high-severity matches that had published
fixes in the audit database. Each still had 47 high-severity matches
without a listed fix. An isolated restored PostgreSQL rehearsal verified
HTTPS account access, tenant isolation, sensor ingest, and worker
processing on the updated backend.
The updated images were activated after CA-verified HTTPS checks, and the
Dockerfile update passed [GitHub Actions run 48563740825](https://github.com/Avinash78799/detexis-ai/actions/runs/48563740825).
Local activation evidence is in `outputs/debian-refresh-20261210-runtime.json`.

The 10 December installed-library audit found matching third-party Python
dependency versions across the running API, worker and maintenance
images. pip-audit checked 38 packages in that shared set and 16 in the
scanner image, with no skipped packages or known advisories returned.
The pull-request workflow now audits the packages installed in the
actual API and isolated scanner images. This evidence covers Python
packages on that date. OS and service images require separate assessment.

The request feed reports a site's oldest pending activity even when it is
outside the 50 displayed requests. A restored PostgreSQL fixture with
300,004 events confirmed the delayed and clear states, use of a pending
index, and refusal of access by a different owner.

The workspace now reports the remaining scan cooldown and links to the
website's scan history. A mobile Chrome fixture exercised the real owner
endpoint and followed the history link using keyboard controls.

Optional alert configuration errors no longer stop the maintenance cycle.
The outbox preserves pending deliveries for affected sites and continues
processing other valid sites. Outbound SMTP requires a trusted certificate
matching its host. The PostgreSQL rehearsal used a stub destination and
verified that maintenance remained healthy with invalid configuration.

On 10 December, the actual local Detexis Flask entry used installed SDK
0.1.4 to send telemetry to an isolated copy of the deployed backend with
PostgreSQL, Redis and RQ. Verified HTTPS covered the site-specific
preflight, processed event, configured canary alert, first heartbeat,
stored query redaction, and key revocation while the host stayed available.
The rehearsal covered synthetic traffic on the local entry. Report:
`outputs/shield-perf-current-detexis-64cedafc89/pilot.json`.

On 8 December, the local API, three workers and maintenance were aligned
to the same backend image from commit `9b2757c`. The exact image passed a
ten-minute HTTPS test with four synthetic sites and 300,000 workload events
at 500.169 events/s. Worst-site processing p95 was 0.449 s, with zero final
pending events, failed jobs or worker restarts. The rollout started from an
idle queue after restoring a fresh backup offline at migration `0012`.
Data digests, other containers and trusted HTTPS readiness passed after
deployment. The backend image bundles SDK 0.1.3. The website installation
guide separately pins the customer sensor to SDK 0.1.4.

The sensor connection check shows whether the current UTC hour has enough
history for a site-specific traffic baseline. It counts only the same UTC
hour on each of the previous seven days. A mobile Chrome fixture verified
the learning and ready messages using the keyboard. Backend checks covered
missing hours and exclusion of another site's data.

On 8 December, the site connection check was updated to report older
unprocessed events even when the newest request already passed analysis.
An isolated PostgreSQL rehearsal upgraded a populated archive from
`0009` to `0012`, verified the partial pending-event index, and exercised
the owner API over HTTPS. Four owners each saw their backlog appear and
clear, and each was denied another site's connection details.

On 7 December, an isolated Chrome session at a 390 px viewport exercised
account recovery and permanent account deletion over loopback HTTPS.
Recovery masked the saved code, issued a replacement and let the owner
dismiss it while the website list loaded. A rejected deletion preserved
the workspace, cleared the submitted fields and returned keyboard focus
to the password field. A successful deletion moved focus to its
confirmation heading and cleared the displayed recovery code. The test
used SQLite and fakeredis. All 57 JavaScript tests passed.

On 30 November, the local API was updated to serve the workspace alert refresh
fix. The previous image was retained for rollback and the database backup was
verified before the update. The served JavaScript matched the candidate image.

The same API and worker images passed a separate Chrome rehearsal with
disposable PostgreSQL and Redis. Each published SDK example delivered a
site-scoped, redacted event. A Flask honeytoken hit appeared as an alert. The
alert link remained visible after a simulated HTTP 503, refreshed after
recovery and cleared after a simulated HTTP 401. Mobile onboarding, key
revocation, keyboard triage and isolation between two synthetic owners also
passed. The fixture stack was removed after the test. The runtime and browser
reports are in `outputs/workspace-alert-refresh-20261130-runtime.json` and
`outputs/workspace-alert-refresh-browser-20261130.json`.

On 27 November, the local installation page served the Git pin for SDK 0.1.3.
Pip installed that revision in a separate directory. Both middleware imports
and all installed SDK modules matched the pinned source. On a disposable
PostgreSQL, Redis and RQ stack, the FastAPI and Flask examples from the served
page each emitted a request for its own synthetic site. The worker processed
both requests. PostgreSQL contained the expected paths and statuses, with the
seeded password value redacted. The Flask honeytoken hit appeared in the inbox
and its owner saved a review. The second owner received 404 for that incident.

An earlier rehearsal closed each sender immediately after the request and
failed the delivery assertion. In the passing run, each app stayed running
until its connection status reported processing. The sensor buffers events in
memory and immediate process shutdown can lose a pending batch. The guide
activation and browser results are in `outputs/sdk013-install-guide-20261127-runtime.json`
and `outputs/sdk013-guide-browser-persistent-20261127.json`. A permissioned
real-site trial remains open.

The 26 November Chrome rehearsal passed with the deployed API and worker images,
PostgreSQL, Redis and synthetic owners on disposable loopback HTTPS. A request
event submitted to ingest produced a worker-detected incident with request
evidence. With 30 additional seeded incidents, keyboard pagination, triage and
saved decision history passed. A second owner could neither read nor update the
first owner's incident. Revocation returned 204, the old key returned 401, and
both the replacement and the other site's key returned 200. An earlier run
failed the old-key assertion without recording its HTTP status. The passing run
waited for the revoke response and checked the specific key's saved state.
All fixture resources were removed. Screen-reader testing and a permissioned
real-site pilot remain open. Report: `outputs/incident-postgres-browser-key-evidence-20261126.json`.

The inbox now checks one additional owner-scoped row before offering Load more.
A second PostgreSQL rehearsal verified that exactly 31 incidents requested in
one page return no continuation cursor and that default-size pagination still
reaches the last item. Five inbox API tests and nine inbox UI tests passed.
The candidate report is `outputs/incident-final-page-candidate-20261126.json`.

On 26 November, an isolated Chrome run with a 390px viewport and 31 synthetic
incidents verified keyboard focus across the final page of the inbox. Pressing
Enter on Load more moved focus to the first new incident heading, and Tab
reached its named Investigate button. After a keyboard-initiated save, focus
returned to Save decision, the nearby status confirmed the save, and the note
appeared in decision history. All 44 frontend tests and five inbox API tests
passed. The Chrome fixture used loopback HTTPS, SQLite and fakeredis. It logged
Windows connection resets during teardown. Screen-reader and production-stack
browser acceptance remain open. Private report:
`outputs/incident-keyboard-verified-20261126.json`.

The same inbox script and template from `c4d828b` are now active on the
computer-hosted API. A private backup preceded activation. The candidate and
running image matched the expected 67-file manifest, with just those two inbox
files changed from the previous image. The existing differences from checkout
in `maintenance.py` and `ml_runtime.py` were preserved in this UI-only release.
Database row digests and other container identities stayed unchanged.
CA-verified HTTPS readiness and the hash of the served inbox script passed.
Private runtime evidence is in `outputs/incident-keyboard-20261126-runtime.json`.

On 25 November, the incident inbox explanation and focus changes were deployed
through commit `c1c4e89127100afd14089662139f24d353556ee8` after all four jobs in
[Actions run 45460901431](https://github.com/Avinash78799/detexis-ai/actions/runs/45460901431)
passed. The API update verified 66 source files, served inbox script, unchanged
database digests and trusted HTTPS readiness after backup. Current override:
`outputs/compose.inbox-focus-20261125-active.private.json`.

The expanded isolated Chrome rehearsal verified incident heading focus,
correlation text, a saved review decision and its history, in addition to the
two-site onboarding checks. The first run timed out on the test's exact
dropdown-label selector; the corrected accessible-role selector passed. Windows
connection-reset warnings appeared during teardown. This fixture uses SQLite
and fakeredis. PostgreSQL/Redis browser acceptance and screen-reader checks
remain open. Private reports: `outputs/incident-browser-20261125.json` and
`outputs/inbox-focus-20261125-runtime.json`.

Multi-site onboarding now preserves each site's initial credentials in its own
hostname-labelled block. A second website no longer replaces the first site's
one-time secrets. A fresh isolated Chrome fixture reproduced the previous
failure and verified the correction, focus placement, replacement issuance
during refresh, revocation, owner isolation, sign-out cleanup and 390px layout.
The fixture used SQLite and fakeredis with synthetic accounts on loopback HTTPS.
It does not establish production-stack browser acceptance or screen-reader use.

Commit `c4d9569fa58313b45f120030037dfb6af0509ef2` passed 487 local Python tests
with five skips, all 34 frontend tests and all four jobs in
[Actions run 45407794833](https://github.com/Avinash78799/detexis-ai/actions/runs/45407794833).
The API-only activation verified 66 source files, served workspace/script,
unchanged database digests and trusted HTTPS readiness after backup. The current
override is `outputs/compose.initial-credentials-ui-active.private.json`.
Private evidence is in `outputs/initial-credentials-ui-20261124-runtime.json`
and `outputs/sdk-workspace-browser-fixed.json`. The complete transfer handoff
is `outputs/DETEXIS-SHIELD-COMPLETE-HANDOFF.txt`, outside the checkout.

SDK 0.1.2 adds an optional, bounded retry window for short collector outages.
The packaged wheel matched all six SDK source files. In a real loopback ASGI
rehearsal, all 66 host requests succeeded while the collector returned 503.
Forty queued events and one in-flight event arrived after recovery. The other
25 were counted as overflow drops. See `SENSOR.md` for details and limitations.

The installation guide now pins `00d700546396d9eedb4b70f5d991e9086ed6e318` and
shows a 30-second retry window in both framework snippets. Sixty-six focused
tests and [all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45404032828)
passed for `575a5337be4062c710229b3e99cc742bb321e434`.
Docker Desktop was initially unavailable. After the engine resumed and the
existing service recovered, the backup-first API-only update passed local
HTTPS readiness and served-guide verification. Database row digests and other
container identities were preserved. Existing website sensors require an
upgrade and restart to opt in. The current local override is
`outputs/compose.sdk-outage-guide-active.private.json` and private proof is
in `outputs/sdk-outage-guide-20261124-runtime.json`.

The API returns a generic retryable 503 for database operational errors.
Twenty focused tests and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45376356575)
passed for `ace3f7542672437eec6ee66301ae750f11086091`. An isolated fixture
verified liveness, readiness and ingest responses while PostgreSQL and Redis
were stopped, then processed all 101 events after a staged restart, including
one event retried over HTTP. A separate four-minute fixture processed the
60,000-event outage backlog while ingest continued at 500 events per second.
See `QUEUE-RECOVERY.md` for both protocols and their limits.

The computer-hosted update replaced only the API, with all 66 source files
verified. Database row digests and other container identities were preserved.
CA-verified local HTTPS readiness passed after backup. That activation used
`outputs/compose.dependency-outage-active.private.json`, with private proof in
`outputs/dependency-outage-20261124-runtime.json`.

Maintenance now checks deferred events roughly every five seconds, up to 4,000
rows older than 15 seconds each pass. It still runs its full cycle roughly
once a minute. Thirty-one focused tests and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45371398464)
passed for `812c8767180a0e266b18ce54eda4cbd1a72bbbed`. A two-minute isolated worker
outage at 500 events per second accepted 60,000 events and drained them 86.547
seconds after worker startup was requested. Ingest had stopped by that point.
See `QUEUE-RECOVERY.md` for the rehearsal and its limits.

Only the local maintenance service was replaced after backup. Its 66 source
files matched. Existing database row digests and other container identities
were preserved, and CA-verified HTTPS readiness passed. That activation used
`outputs/compose.recovery-cadence-active.private.json` and private proof is
in `outputs/recovery-cadence-20261124-runtime.json`.

Event ingest and pending-event recovery now stop publishing into the shared
waiting list at 256 jobs. Accepted events remain in PostgreSQL for later
recovery. Twenty-eight focused tests and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45362011679)
passed for `6cfa202cb516c225f8b895973bb040cfc54650ef`. An isolated outage rehearsal
verified 3,200 accepted and processed events across four sites, with 640 deferred
after queue saturation. See `QUEUE-RECOVERY.md` for workload and scope.

The local API and maintenance services were updated after backup. All 66
source files matched in each service, database digests were unchanged, and
CA-verified HTTPS readiness passed. Other services, including all three
workers, kept their container identities. That activation used
`outputs/compose.queue-bound-active.private.json` and private proof is in
`outputs/queue-bound-20261124-runtime.json`.

Reconnaissance and exploit indicators now receive an ordered correlation only
when Shield recorded reconnaissance strictly before an exploit indicator in the
same incident. Historical labels without timestamp evidence are displayed as
indicators observed with order unverified. The six ordering cases include
delayed jobs, reversed timestamps and ties. Thirty-five focused checks and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45358121028)
passed for `7683c4194b21878df93e4d7d00fb6a0b3c1696a8`.

The backup-first local PostgreSQL migration reached `0010` and preserved all
existing application row digests. The first Compose replacement command was
rejected because it specified a worker scale for an API-only operation. The
corrected retry updated the API and all three workers, verified all 66 source
files in each container, and passed CA-verified HTTPS readiness. The two new
columns remained null for historical rows. That activation used
`outputs/compose.incident-order-active.private.json`. The previous API code
is available with the new revision file for rollback without dropping columns.
Private evidence is in `outputs/incident-order-20261124-runtime.json`.

Incident start times now reflect the earliest matching request received, even
when an older batch is processed after a newer one. The regression reproduced
the incorrect start time and now checks both timestamps, incident count and
alert deduplication after a retry. Twenty-two focused tests and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45354571859)
passed for `7922dcc84c9007382a892c19e89888c674721211`. All three local workers
passed health and source checks after a backup and an idle-queue check. HTTPS
readiness passed and database row digests were unchanged. This update applies
as requests are processed. Its override was
`outputs/compose.incident-timeline-active.private.json`. Private verification is
in `outputs/incident-timeline-runtime-20261124.json`.

The request feed now shows pending requests among its 50 visible rows and warns
when any of them has waited over a minute. A dashboard regression checked that a
newer analyzed request no longer hides an older pending request.
[All four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45354022726)
passed for `e824cb6462f0fabc6d6e621be821d0f77828be75`. The local API update passed
source verification and CA-verified readiness after a database backup. Database
row digests and worker and maintenance containers were preserved during that
API update. Its override was `outputs/compose.dashboard-backlog-active.private.json`.
Private evidence is in `outputs/dashboard-backlog-runtime-20261124.json`.

Dashboard refresh controls now preserve scan details and keyboard focus. Owners
can pause automatic updates and use manual refresh when the feed is idle. The
live status announces errors and state changes, with the update timestamp shown
separately. All 32 JavaScript checks, three dashboard route tests, and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45353510532)
passed for `a0903ade977a5714e70749aa5daf82bc1feb7790`. The API-only activation
verified the served script and HTTPS readiness after backup. Full signed-in
browser and assistive technology checks remain open.


The site dashboard now distinguishes an unconnected sensor, a heartbeat without
recent requests, received requests awaiting analysis, delayed processing, and
an analyzed request. The full owner page and feed refresh route passed a
synthetic lifecycle test. Seven focused tests and
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45322291357)
passed for `81aec2a63b29b58c76a459dcfb85c189c79699b2`. The API-only activation
verified source hashes and local HTTPS readiness after backup. The local
override is `outputs/compose.dashboard-onboarding-active.private.json`.
Signed-in visual and accessibility acceptance remain open.


The validation privacy fix in `faddd53488b15d288830987b407f1ef068a4d08f`
is now active in the local API. Invalid POST requests to ingestion or the
owner API receive HTTP 422 without echoed input. Thirty-three focused tests,
[all four CI jobs](https://github.com/Avinash78799/detexis-ai/actions/runs/45320082507),
and a live CA-verified invalid-login response check passed. The API image is
`sha256:c905f3c08cbcf57f1a8f0d4f302ec6a8d0bcac36d7866dcb4871384b13e7723b`.
Backup `outputs/computer-backups/shield-20261124T034451Z-2689eff7.dump`
and rollback configuration are retained. The active override is
`outputs/compose.validation-privacy-active.private.json`.


On 24 November Docker Desktop resumed and CA-verified local HTTPS readiness
passed. The API now masks recognized sensitive query names before storing new
events, including bracket and dotted names sent by older sensors. SDK 0.1.1
remains the way to mask those fields before transmission. Existing stored
telemetry was untouched. The ingestion regression and 44 focused checks
passed, as did all four CI jobs for `89bf05176fe5ed1747d7e82f716375e87a2a2774`
([run 45317739818](https://github.com/Avinash78799/detexis-ai/actions/runs/45317739818)).
The API now runs image
`sha256:857b022ad0c1eeb47911dd5a05e5e5687ad6dd3bf4b60b2d68731c54a76e7f50`.
Activation preserved SDK 0.1.1 and verified 65 backend source files, all table
digests, and local HTTPS. The private activation report is
`outputs/ingest-redaction-runtime-20261124.json` and the active local override is
`outputs/compose.ingest-redaction-active.private.json`. The ten-minute ingest capacity rerun passed at 500.16 events/s with a
fully drained queue. See `MULTITENANT-PERFORMANCE.md` for scope and latency.


SDK 0.1.1 performance revalidation, 23 November: two four-client Windows loopback
runs passed every-client and pooled median <5 ms/p95 <10 ms for normal, large and
nested-secret profiles, online and refused collectors. Worst-client median/p95
was 0.901/6.948 ms, then 0.715/5.705 ms. Each online case received 2,640 events
with no seeded-secret matches/drops; refused cases accounted for all drops on
shutdown. Actual loaded package version and six SDK hashes matched the verified
wheel across both runs. The harness now refuses loaded-source mismatch before
measurement. Eight harness tests passed. Complete reports, diagnostic calibration
and hashes are in `sdk-011-socket-check.json`; scope is in `SOCKET-OVERHEAD.md`.
Tool CI passed all four jobs in Actions run 45236294936. Remote/TLS, Linux, representative traffic and prolonged
operation remain open; the earlier backend capacity result is not a new
post-SDK-upgrade capacity measurement.

SDK nested-query privacy update activated, 23 November: ten synthetic cases
reproduced unmasked values under names such as `credentials[password]`,
`auth.token` and `users[0][passwd]`. Source package version 0.1.1 now recognizes
whole sensitive-name components separated by brackets or dots; names such as
`password_policy`, `tokenizer` and `cardinality` retain their values. Shared
features use the same name predicate. Fifty-seven focused checks passed, including
both runnable middleware installation examples, repeated/encoded fields, decoder
equivalence and feature consistency after masking. This remains named-field
redaction, not comprehensive personal-data removal. Paths, user agents, field
names and unrecognized fields can still contain private data. No historical
telemetry was altered. Customer sensors gain this protection only after their own
upgrade/restart. No public PyPI release is claimed; ML remains
disabled pending evaluation with the matching preprocessing representation.

Source commit `0a64d7c9d05c8b4c02ef444b22dcb29c000d75c0` passed all four jobs in
[Actions run 45182577169](https://github.com/Avinash78799/detexis-ai/actions/runs/45182577169).
The installation guide now pins that immutable source and explains upgrading and
restarting existing sensors. An initial offline wheel build stopped because the
test environment lacked setuptools; pip's isolated build then succeeded without
modifying the application environment's dependencies. Wheel
`detexis_shield-0.1.1-py3-none-any.whl` has SHA256
`ff18c2246830814cb454888dd9a6b870342c6bbe2a3e9eb34f442ba5f707dac5`.
A fresh disposable target installation verified version 0.1.1, the actual import
location, byte matches for all six package source files, nested masking and
feature consistency. See `sdk-wheel-check.json`; the wheel is retained privately
in `outputs/sdk-0.1.1-release`. Earlier SDK socket benchmarks must not be relabelled
as 0.1.1 results.

Activation commit `2ff36c6638f839760488230a31ca59c4facf4b37` passed all four jobs in
[Actions run 45183119112](https://github.com/Avinash78799/detexis-ai/actions/runs/45183119112).
The verified wheel was installed offline into a candidate image; all other
installed package versions matched the previous services. After idle-queue checks
and backup `outputs/computer-backups/shield-20261123T132344Z-c72ab636.dump`, API,
three workers and maintenance were updated to image
`sha256:03e15921e869d2d1b51cb46153889d51218ff7916f12324a04e7488847ce5f7a`.
All five containers became healthy and verified actual SDK 0.1.1 imports, six SDK
file hashes, nested masking/features and all 65 backend source hashes. Environment,
command and every table row digest were unchanged; the scanner was preserved.
CA-verified HTTPS readiness and the served install pin passed. Previous role
images/configuration are retained for rollback. No customer-sensor installation,
target traffic, migration or ML activation occurred. Private evidence:
`outputs/sdk-011-runtime-20261123.json`.

Logout invalidation-race correction activated, 23 November: a deterministic
test reproduced HTTP 500 if a valid session was removed after authentication but
before logout's second session lookup. Logout now deletes by token hash without
requiring a row to remain, then clears the cookie. Authentication/origin/CSRF
dependencies remain in place. Seven focused account/logout/removal checks passed;
the strengthened final regression also verifies invalid CSRF refusal and another
device's continued access. It models invalidation at the authentication/handler
boundary rather than claiming a threaded PostgreSQL race test. No real account
or session was changed by these tests or activation.

Commit `c52b9787c1afefe20196a2882613c44984dd23fc` passed all four jobs in
[Actions run 45181432928](https://github.com/Avinash78799/detexis-ai/actions/runs/45181432928).
After backup `outputs/computer-backups/shield-20261123T131307Z-f1719007.dump`,
the API alone was updated to image
`sha256:1488283264fd9e9aff72eb5dad40600125d0d135ec638b36c3a3d0aad723fde5`.
All 65 source files matched the tested source; environment and every table row
digest were unchanged. Worker, maintenance and scanner identities were preserved.
API health, CA-verified HTTPS readiness, served UI hashes and unauthenticated
session refusal passed. Cached dependencies were retained; no migration occurred.
Previous-image rollback configuration is saved, and the activation helper now
automatically restores the previous API if post-update verification fails.
Private evidence: `outputs/logout-race-runtime-20261123.json`. Signed-in rendered
logout/recovery acceptance and broader session concurrency remain open.

Scanner destination hardening activated, 23 November: mocked regressions
reproduced acceptance of Azure's `168.63.129.16` platform service address (also
through mapped IPv6), and explicit URL port zero being treated as the default.
The fetch policy now rejects that platform destination before connection and
distinguishes a missing port from zero. Direct/mixed DNS answers and redirect
re-resolution are covered, with public-target/80/443 positive controls. Forty-six
focused scanner/scheduling checks passed. No cloud endpoint or real site was
contacted by these tests. Microsoft documents this special host-node destination
and its port-80 WireServer role in its
[platform IP overview](https://learn.microsoft.com/azure/virtual-network/what-is-ip-address-168-63-129-16).
The restriction is in the scanner's HTTP target policy, not an OS firewall change.
This is not a complete SSRF audit.

Commit `01f23dd4e0b82528523e0bb1f0245058e1a8d8b0` passed all four jobs in
[Actions run 45180186334](https://github.com/Avinash78799/detexis-ai/actions/runs/45180186334).
The first deployment attempt stopped before replacement because Docker could not
find the running scanner's original image metadata. Its read-only container was
preserved as local rollback image
`sha256:019e19bff217ee88dbbfedef9a3d7694bd892e8379ac4b97dea8de75ae4e49ec`.
After backup `outputs/computer-backups/shield-20261123T130655Z-22d1bd88.dump`,
only the scanner was replaced with image
`sha256:3b1d266a2a15f153c0ca399a93958cdd79bfbf14c138ce0dddd6c30ef6fbb7a6`.
All four scanner source files matched. Its environment, UID, command, read-only
filesystem, memory/CPU/PID limits, capabilities, security options, mounts, port
bindings and network memberships were preserved. Installed IP/port policy checks,
the internal scanner API and CA-verified local HTTPS readiness passed without a target
fetch. All table row digests and API/worker/maintenance identities were unchanged.
Cached dependencies were retained. No firewall change, migration or account
mutation occurred. Private evidence: `outputs/scanner-policy-runtime-20261123.json`.

Replacement-key refresh correction activated, 23 November: the previous UI
appended a one-time secret to a website card that could already have been removed
by a refresh. A synthetic regression reproduced the failure. Issued keys now
appear in a stable, hostname-labelled area outside the replaceable website list,
without browser storage or secret-bearing live announcements. Confirmed account
deletion clears the area; an issuance response from an obsolete session cannot
restore it. Thirty frontend tests and five focused Python account/installation
tests passed, followed by nine focused key/deletion checks including the new
late-response case. Signed-in rendered acceptance remains pending.
Browser account/key creation still requires its existing specific
approval; no real account, key or browser session was changed by these tests.

Commit `0b0d7dd570e1a869a4bdd9114fb4f7bc61fc802e` passed all four jobs in
[Actions run 45179094796](https://github.com/Avinash78799/detexis-ai/actions/runs/45179094796).
After backup `outputs/computer-backups/shield-20261123T125836Z-33aafb97.dump`,
the API alone was updated to image
`sha256:66f8412327bbfb667757a5b5853bafeba91ec941355e29311446da221fffa4bb`.
All 65 application/migration files matched source, and the served account script
matched its source hash. The served page includes the stable issued-key area.
Environment and every table row digest were unchanged; worker and maintenance
containers were preserved. API health and CA-verified HTTPS readiness passed.
Cached dependencies were retained; no migration or account mutation occurred.
Private evidence: `outputs/issued-key-ui-runtime-20261123.json`.

Scan scheduling correction activated, 23 November: the prior scheduler
reproduced replacement of an old pending scan and duplicate queue publication.
The source now retains pending records, commits new records before publishing,
and serializes deterministic RQ job publication under the site's processing lock.
Active queued/started/deferred/scheduled jobs are retained; terminal jobs can be
replaced while the database scan remains pending. API requests use the same
publisher. Thirty-seven focused checks passed, covering pending-record retention,
repeat publication, complete synthetic Redis loss, scanner gates and maintenance.
A PostgreSQL simultaneous-publisher check passed in CI. No target scan or
external request was made by these scheduling tests. Partial Redis corruption
(a queued job hash surviving without its queue entry) and crash/timeout recovery
of an active dispatcher remain separate cases.

Commit `702152764dd51c3509ac6e6be6a6ad80ded39734` passed all four jobs in
[Actions run 45176930314](https://github.com/Avinash78799/detexis-ai/actions/runs/45176930314).
Following backup `outputs/computer-backups/shield-20261123T124438Z-0940f166.dump`,
API and maintenance were updated to image
`sha256:317b5a92a5406702af6a670b8295ac52b69ac66aae5b8f2603811119d18de563`.
Both services' 65 application/migration files matched the tested source;
environment/command and every table row digest were unchanged. Workers were
preserved: their dispatcher body and job arguments remain compatible. API and
maintenance health and CA-verified HTTPS readiness passed. Previous role images
remain available for rollback. Cached dependencies were retained. No migration,
account mutation or target scan occurred. Private evidence:
`outputs/scan-scheduling-runtime-20261123.json`.

Alert outbox priority corrected on 23 November: tests first reproduced older
unconfigured rows consuming the entire delivery batch. Configured sites now take
priority; destination-free alerts are marked once and reconsidered when their
site receives configuration. Regressions cover backlog fairness, later channel
configuration and retrying only a failed channel after partial delivery. All
delivery calls in these checks are mocked; no messages were sent. The related
22-test local run and three final outbox checks passed. Commit
`767d80959b19bd87a06d707725e943baed6c96be` passed all four jobs in
[Actions run 45176054278](https://github.com/Avinash78799/detexis-ai/actions/runs/45176054278),
including PostgreSQL execution of the new outbox cases. This does not prove
external provider delivery, broad tenant scheduling fairness or exactly-once
delivery across a process crash after a provider accepts a message.

Maintenance alone was updated after backup
`outputs/computer-backups/shield-20261123T123908Z-76548dd7.dump` to image
`sha256:64fc8f05000f2e84fc3daf5986321440c89b335bcfd2dcc4171d2d1cfb522655`.
All 65 source files matched. Environment/command, all database row digests and
API/worker identities were unchanged; maintenance health and verified HTTPS
readiness passed. Cached dependencies and existing notification settings remain.
Private evidence: `outputs/outbox-priority-runtime-20261123.json`.

Cleanup locking correction activated, 23 November: an isolated PostgreSQL 16
rehearsal reproduced `Cleanup erased a busy site` against the previous source.
Cleanup now obtains the worker/triage Site NO KEY UPDATE lock with SKIP LOCKED,
then deletes each site's expired graph in one transaction. Busy sites are retried
on a subsequent pass; idle sites can still make progress. Completed sites remain
committed if a later site's cleanup fails. Browser-session expiry is independent.
All 21 focused checks passed after the correction; the final eventual-retry
assertion also passed against the isolated database. This is not a busy-tenant
starvation bound or large-history performance result.

Commit `95266a80e1edf216f7a93b8784b6bd49018e242a` passed all four jobs in
[Actions run 45175299409](https://github.com/Avinash78799/detexis-ai/actions/runs/45175299409).
After fresh backup `outputs/computer-backups/shield-20261123T123422Z-b0d60d64.dump`,
maintenance alone was replaced with image
`sha256:a3c52b3dcabcfffe2a75288e3a7683eff96b9f6e127533d4d566d034a9208d50`.
All 65 source files matched the tested source. Environment, command and all table
row digests were unchanged; API/worker container identities were preserved.
Maintenance health and CA-verified HTTPS readiness passed. The prior maintenance
image remains available for rollback. Cached dependencies were retained; no
migration or account mutation occurred. Private evidence:
`outputs/retention-locks-runtime-20261123.json`.

Retention graph/rollback validation on 23 November: commit
`b118cd6c74352f4f29768f1b31ee7e1255d5aed2` passed 20 focused local tests and all
four jobs in [Actions run 45174447772](https://github.com/Avinash78799/detexis-ai/actions/runs/45174447772).
The main job reported 431 passing Python tests with no skips. The new PostgreSQL
check exercises expiry of incidents and their alert/review children, preservation
of recent records for two sites, repeated cleanup, and complete transaction
rollback when interrupted after child deletion. Redis request-window behavior is
simulated in this focused PostgreSQL test. It does not prove concurrent cleanup,
large-history performance or outage behavior. These are test-only changes; no
production service or existing owner data was changed.

| Requirement | Current evidence | Remaining proof |
| --- | --- | --- |
| Keep pace with changing threats | ClamAV signature updates/stale-definition refusal; locally active rule release 2026.11.21.1, owner coverage inventory, source fingerprints, CI release gate, SQL/evasion and assignment-boundary regressions; see `RULE-RELEASES.md` | Activate/observe dependency updates; advisory relevance checks, independent FPR evaluation, rendered coverage-page review and traffic/job rollback scenarios |
| Replace legacy predictions with evidence-based analysis | Authenticated request/file browser flows, desktop/mobile checks, six real-engine harmless fixtures including archive-limit review; 335 CI Python / 12 Node tests; see `ANALYSIS-UI-REVIEW.md` | Broader file compatibility, failure-state browser checks and resource/abuse load; harmless fixtures do not prove real-malware recall/FPR |
| Connect the existing Detexis deployment | Lightweight root entry, preserved archive/data, HTTPS-origin validation, ownership proof and migration tests | Vercel preview, configured live Shield origin and verified production rollout; legacy accounts/history are intentionally separate |
| ASGI/Flask sensor, bounded/retried fail-open delivery, redaction/features/config/heartbeat | SDK source, sensor/Flask/retry tests, API-stop acceptance | Persistent-host socket/concurrent overhead and actual deployment configuration |
| <5 ms median / <10 ms p95 added latency | ASGI passed two concurrent Linux runs. Flask 3.1.3 with the installed SDK 0.1.4 wheel and Gunicorn 26.2.0 passed three concurrent Linux runs, with worst added p95 8.569 ms and highest added median 0.396 ms across online and refused-connection cases. See `SOCKET-OVERHEAD.md` for settings and prior Waitress misses. | Verify actual site workloads, worker settings, remote TLS and long-lived sensing. |
| Ingest/Redis/RQ, tenant-key boundary, idempotency, migrations | CI PostgreSQL/Redis checks and concurrency/isolation tests | Actual-host acceptance and abuse/load review |
| Twelve mapped rules, honeytokens, incidents/correlation/baselines | 72 positive/negative rule cases plus pipeline/baseline/triage tests | Representative false-positive review and permissioned traffic |
| Accounts, owner workspace, key/site management, recovery/removal | PostgreSQL race/HTTPS CI and backup-first local activation; one isolated warm removal erased 75,001 events, 384 incidents and 3,840 actions in 0.219 s while other tenants' row digests/access stayed intact (`ACCOUNT-REMOVAL.md`) | Current HTTPS recovery submission, rendered removal/error-state/accessibility acceptance, larger/concurrent removal measurements |
| Understandable responsive UI | Prior desktop/mobile workspace review; current public-page review; failed website-list loading preserves the signed-in workspace, one-time recovery code and stale cards with an explicit refresh action (JavaScript regression tests) | Full keyboard/assistive-technology, Chrome-specific and refresh/error-state browser checks; the local embedded-browser synthetic registration, coverage navigation and three request-inspector submissions passed on 21 November (`ANALYSIS-UI-REVIEW.md`) |
| In-app alerts | Inbox/evidence/audited decisions verified | Real-site operational use; external delivery intentionally deferred until sender setup |
| Verified-domain isolated scanner and scheduled rescans | Scanner tests, isolation configuration and local network checks | Permissioned verified-domain scan on final host; no unverified scan is authorized |
| ML judged by FPR, time/session split and cross-dataset test | Logistic/XGBoost/SHAP checks; calibration; complete CSIC audits; CIC structure/CSV audits, generated-flow archive transfer/CRC/schema checks (2,830,743 labeled rows plus 288,602 counted blank records), and paired 54,713-frame development-corpus replay: old rules 140 matches, corrected rules zero (`ml/CIC-DOWNLOAD-AUDIT.md`) | Compatible request-level attack/benign samples with validated time/session metadata and labels through the smaller-data route (`ml/SMALL-DATA-ROUTE.md`), independent real benign traffic and ML evaluation; more full-day captures are no longer requested from the owner; corrected-corpus rule counts are not independent ML evidence; ML remains disabled |
| 500 events/s for ten minutes | The 6 December recovery repeat accepted 300,000 events at 500.195 events/s using three workers. Worst-tenant processing p95 was 3.643 s, with zero final backlog, failed jobs or worker restarts. The preceding 72.591 s miss remains documented in `MULTITENANT-PERFORMANCE.md`. | Verify real site workloads, remote latency and ML-enabled capacity. |
| Durable deployment and operations | Compose/TLS definitions, worker/maintenance health probes; isolated active-job registration-loss rehearsal completed once before one warm restart in 122.844 seconds (`WORKER-RECOVERY.md`); populated host-copy recovery including scans, incident reviews and session exclusion, followed by isolated HTTPS owner access and resumed ingest (`BACKUP-RESTORE.md`); 400 committed pending events recovered after queue loss, with duplicate RQ/HTTP delivery preserving counters/outbox. A separate five-minute worker outage accepted and recovered all 150,000 synthetic events while the waiting queue stayed capped (`QUEUE-RECOVERY.md`) | Persistent HTTPS origin, off-host backup restore, live application cutover, storage capacity during longer outages, monitoring destination, operator contact/privacy/removal process |
| Zero cost and no card | Owner chose computer hosting; no cloud account is required; see `COMPUTER-HOSTING.md` | Working Docker engine, stable reachable HTTPS access for remote sensors, availability and backup arrangements |
| Five to ten real sites and honest resume/demo | Onboarding runbook and [37-second local demo](demo/Detexis-Shield-demo.mp4) showing the working incident flow with labeled synthetic requests | Owner permission, installation, observed usage and actual site count |

## Local workspace update checked on 21 November

Commit `86149bd52fe3f7d515a1d80fe62e50ee95fb6501` passed all four jobs in
Actions run `44518911644`. Its workspace-list recovery change is now installed
in local API image `sha256:6fb15266266b704e31e1e64b1ab6c16b28292f7e4c6b6f7953cfad14b81ffd8b`.
The existing Docker engine/services were stopped when inspected. They were resumed
using their saved configuration; the API was updated after a fresh private backup
and a candidate-source comparison. All database table row digests remained equal,
including both existing accounts. Cached dependencies were retained.

Read-only, CA-verified HTTPS checks passed for readiness and the new refresh
assets. API, both workers, maintenance, database, Redis and ClamAV became healthy;
the scanner and local proxy were running. The first HTTPS check encountered an
expired cached leaf immediately after proxy start. Caddy's logs then confirmed
renewal under the existing local CA; the subsequent verified check passed without
bypassing TLS or installing trust. Private evidence:
`outputs/workspace-refresh-runtime.json` and backup
`outputs/computer-backups/shield-20261121T043444Z-62d1b687.dump`.
No owner account/session/key was changed by these activation checks. Rendered
signed-in refresh/error-state acceptance remains open.

## Earlier local update checked on 17 November

GitHub Actions run `44046751761` passed all four jobs: 346 Python tests,
JavaScript checks, dependency audit, Windows helpers, local HTTPS account flow
and ML software smoke. This does not establish classifier quality.

The computer instance was backed up before updating API, worker and maintenance
to migration `0009`. The cached candidate's 63 application/migration files matched
the current source; it reused the existing dependency image rather than fetching
new packages. Previous images were preserved. All three updated services became
healthy. Read-only checks confirmed both existing accounts remained, schema/index
creation, CA-verified HTTPS readiness and unauthenticated owner-API refusal.
The owner also reports that Chrome opens the local page without a certificate
warning. Automated signed-in desktop-browser acceptance remains incomplete:
the browser tool stopped because it could not verify the Incognito URL.
The upgraded database was restored from its private host backup into a separate
database: both user rows matched, constraints validated and the partial unique
health index survived. Site/health history was empty; off-device and populated
history recovery are not established. See `BACKUP-RESTORE.md`.

Next independently actionable work includes deployment-config validation, further
local multi-tenant/abuse checks and accessibility review. External inputs needed
are the chosen computer's operating/backup arrangements, a stable HTTPS origin,
operator contact/backup arrangements, and permissioned owners/traffic. Credit-limited
student hosting, sleeping demos and computer-hosted tunnels cannot be represented
as permanent production hosting. Do not invent timestamps, sessions, labels,
classifier quality or monitored-site counts to close these gates.

Later sensor modes and integrations remain explicit roadmap work in `SENSOR.md`;
their presence in planning documents is not proof they were implemented.

Owner steering on 15 November: keep computer hosting local; no new public tunnel
is being opened. The former temporary hostname expired. A loopback-only Caddy HTTPS configuration and CA-verified account/coverage CI
flow now pass. Windows activation and owner-reported trusted-browser setup now work; public availability and permissioned
remote-site trials remain deferred, not completed.
