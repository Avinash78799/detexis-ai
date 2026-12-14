# Run Detexis Shield on your computer

The workspace runs at [https://localhost:8443/app](https://localhost:8443/app).
For an existing installation, open Docker Desktop, then run the following
command from the `detexis-shield` directory. Include `--with-malware` when the
optional ClamAV service is installed.

```powershell
python tools/computer.py resume --local-https
```

Keep Docker running and the computer awake while monitoring. A Python app
running directly on the same computer can send events to this loopback address.
Remote websites and applications on other computers need a reachable Shield
origin. See [release readiness](RELEASE-READINESS.md) for deployment evidence.

## Start the separate instance

The signed-in workspace also links to [on-demand threat analysis](THREAT-ANALYSIS.md).
Request inspection is included. File-signature scanning is an optional separate
ClamAV engine. Run `python tools/computer.py malware-start` after normal startup.
This creates the engine on first use. On later starts it keeps the installed
container, including its patched image and signature volume.
It requires additional memory and signature updates; unavailable scans never
produce a safety verdict. See that guide for limits and privacy behavior.

Open Docker Desktop and wait until its engine is running. For the initial
installation, run these commands from this directory:

```powershell
python tools/computer.py start --local-https
python tools/computer.py status
```

On an existing installation, use `resume` to keep the deployed images and
settings. On Windows, the update helper takes a backup before rebuilding the
API, workers, maintenance and scanner from the checkout.

```powershell
./tools/update_local.ps1 -BackupDirectory C:\PRIVATE\ShieldBackups
```

The helper runs `python tools/computer.py start --local-https --rebuild` after
the backup succeeds. The application rebuild reuses installed PostgreSQL,
Redis and local proxy containers. The optional ClamAV service keeps its own
lifecycle.

With `--local-https`, resume also verifies the certificate for `localhost` and
requests `https://localhost:8443/ready` through the proxy. It uses system trust
by default. If Python needs a separate trust file, pass `--ca-file` followed by
the path to the reviewed PEM root certificate exported during local HTTPS setup.
`resume` starts the existing containers and then checks API readiness, the
internal scanner connection and the configured worker count. It reports
missing services before starting anything. Use the original release
configuration if you need to recreate containers.

Run the same checks without starting containers:

```powershell
python tools/computer.py verify --local-https
```

Add `--with-malware` to include ClamAV and `--ca-file` with your reviewed local
root certificate if Python needs a separate trust file. Verification returns
an error if a required service is unavailable or too few workers are healthy.

This uses project `detexis-shield-computer`, a separate database volume and private
`.computer.env`. Its random database password is created once, never printed and
ignored by Git. Preserve that file with your private recovery material. If the
database volume exists and the file is lost, startup refuses to invent a new
password. Never edit it to change an existing database's password.

The API is bound to `127.0.0.1:8000`; datastores are loopback-bound and the scanner
is unpublished. If another Shield validation stack owns port 8000, stop that
known project first without removing its volumes. Do not stop unrelated apps.
All services have restart policies. Those policies work only after Docker starts;
they do not start Windows, sign in, prevent sleep or launch Docker Desktop.
Configure Docker Desktop startup and Windows power behavior yourself as desired.

The computer overlay starts three RQ workers. An earlier two-worker validation
on this machine ran a four-site, ten-minute rules-only workload at 500.248
events/s with 4.200-second processing p95 and no final backlog. The equivalent
single-worker run failed.
This is a measured configuration, not a capacity guarantee for every computer,
traffic pattern or enabled feature. See `MULTITENANT-PERFORMANCE.md`.

## Build patched service images

The optional `docker-compose.computer-patches.yml` layer builds PostgreSQL,
Redis, Caddy and ClamAV from the recorded upstream digests. The build applies
the package upgrades available on each image's Alpine branch. The package
versions can change as Alpine publishes updates. The commands below build
local images for review.

```powershell
$patchCompose = @(
    'compose', '-p', 'shield-patch-build',
    '-f', 'docker-compose.yml',
    '-f', 'docker-compose.computer.yml',
    '-f', 'docker-compose.malware.yml',
    '-f', 'docker-compose.local-tls.yml',
    '-f', 'docker-compose.computer-patches.yml',
    '--profile', 'localtls', '--profile', 'malware'
)
docker @patchCompose config --quiet
docker @patchCompose build --no-cache db redis localproxy clamav
```

Review the resulting image advisories and start a disposable instance with a
separate Compose project, volumes and loopback ports. To use the built images
for an existing installation, add the patch layer to the saved release
configuration and retain the installed images for rollback. Restore a fresh
backup in isolation before replacing the PostgreSQL container.

## Connect a website from the local workspace

1. On first installation, export and review the local HTTPS certificate and
   follow the trust instructions for your browser. [Local HTTPS setup](LOCAL-HTTPS.md)
2. Open [the workspace](https://localhost:8443/app), create an account and save
   the one-use recovery code privately.
3. Add a website you operate. Save its sensor key privately and follow the
   [installation guide](https://localhost:8443/app/install) in your signed-in
   workspace to configure the middleware in your FastAPI, Starlette or Flask app.
   Follow the Python certificate instructions in the local HTTPS guide if needed.
4. Restart that application and open an ordinary page on it. Choose **Check
   sensor connection** for the website in Shield. Batches normally flush within
   three seconds and the first heartbeat typically arrives after about a minute.
   Confirm the request in the site's activity feed.
5. To run a domain scan, follow the separate domain-ownership check in the
   workspace. Local sensor operation and domain verification use separate checks.

## Check operations and back up

Set `SHIELD_SUPPORT_EMAIL` in the saved `.computer.env` to the public address you
want displayed in the workspace and data-handling guide, then recreate only the
API with the reviewed build. This is an optional validated `mailto:` contact for
support/data requests. It does not configure SMTP, send email, verify mailboxes
or enable email alerts/recovery. Keep the saved database password unchanged.

```powershell
python tools/computer.py status
python tools/computer.py queue-status
python tools/computer.py logs
python tools/computer.py backup --backup-dir C:\PRIVATE\ShieldBackups
python tools/computer.py stop
```

Replace the backup path with a private directory you control. Backup uses a
unique custom-format PostgreSQL dump and preserves live data. The command copies
the archive into a temporary directory, compares its SHA-256 with the database
container's copy, then publishes the completed `.dump` and its `.dump.sha256`
companion file. Copy both files together for automatic transfer verification.
Restored owners sign in again because new dumps omit browser session rows.
Treat dumps as sensitive because they contain account verifiers and telemetry. A same-computer backup
does not protect against computer loss; keep an encrypted additional copy on
another device/location and rehearse a separate-database restore using
`BACKUP-RESTORE.md`. Backup generation does not prove restore readiness.

Seven-day telemetry retention and a 256 MB Redis cap apply. Retention is not a
disk quota: monitor Docker disk usage. API health checks test dependencies;
worker and maintenance probes test their documented liveness/progress limits.
An unhealthy status does not automatically repair a running unhealthy process.

`queue-status` reads PostgreSQL and Redis directly. It shows the number of
accepted events still pending, their oldest age in seconds, and the waiting,
started and failed RQ job counts. The oldest age is `null` when no events
are pending. The two services are sampled separately, and each job can cover
multiple events. It also shows PostgreSQL database size, the space used by
the events table and its indexes, and space available on the database
container's filesystem. Docker Desktop's container filesystem may report
more capacity than the Windows drive has free. Check host free space as
well. An unavailable filesystem measurement appears as `null`. If pending
age grows across samples, check the workers, maintenance logs and disk
space. The command reports aggregate measurements without request data.

Keep operator contact and outage/recovery instructions available to site owners.

Hourly aggregate counts retain the complete boundary hour (up to one extra hour)
so cleanup does not erase the seventh same-hour baseline sample during the
current hour. Raw requests still expire at the exact retention cutoff. The
23 November regression checks seven- and thirty-day cleanup at three minute
positions for two sites, preserving their distinct baselines while removing
older counts and expired requests. This is source-level validation; local image
activation is recorded separately in `RELEASE-READINESS.md`.

## Real-user acceptance remains required

Computer hosting resolves the need to obtain a cloud server; it does not supply
site-owner consent, a stable reachable URL, uptime, off-device backups, verified
domain scans, representative ML labels or real adoption. Record only actual
permissioned sites and observed usage. See `RELEASE-READINESS.md` for remaining
checks. The benchmark project and its millions of synthetic events are not users.

Include the local HTTPS proxy during setup with `start --local-https`. Use
`resume --local-https` to bring back the installed release with its existing proxy.
At a cold start, the API waits up to about 45 seconds for a successful
PostgreSQL connection before it runs migrations and starts serving. Check the
database service and its saved configuration if the readiness timeout recurs.
The `status` command shows optional
and stopped services; `stop` includes the HTTPS proxy and malware engine while
preserving their volumes. See `SENSOR-HEALTH.md` for migration 0009 and the new
heartbeat-gap signals; running-instance acceptance is separate from source tests.
