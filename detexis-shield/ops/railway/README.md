# Railway deployment

Choose a registration mode before staging the web image. The default is
private. For self-service enrollment use [the public release steps](PUBLIC_SIGNUP.md).
Keep the existing database when changing registration mode. A deployment pause
leaves the current version serving traffic.

This is a separate deployment. Keep one web replica. The
computer's database, accounts, keys, scanner signatures and scheduled backups
do not transfer. Never expose Redis, PostgreSQL or the domain scanner to the
internet. No payment method or paid upgrade is required for the trial.

1. Create the three services below in a fresh Railway project. Use private
   networking for internal connections. Do not use a public database proxy.
2. For `shield-db`, mount the project's 500 MB volume at
   `/var/lib/postgresql/data`. Set `PGDATA=/var/lib/postgresql/data/pgdata`,
   `POSTGRES_USER=detexis`, `POSTGRES_DB=detexis` and
   `POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256`. Set `POSTGRES_PASSWORD`
   to a fresh 40-byte random value encoded in hex using Railway's private
   variables. Upload only `postgres.Dockerfile` renamed to `Dockerfile`.
3. For `shield-scanner`, use `backend/Dockerfile.scanner` as `Dockerfile`
   with its four COPY inputs at the original relative paths. No credentials
   are needed. Network isolation here is weaker than Compose because services
   share a project network. Keep the scanner private and credential-free.
   Preserve DNS and IP checks, connection pinning, redirect limits, proof
   validation and request budgets. Limit project access to operators.
4. For `shield-web`, set the variables below and a separate random
   `SHIELD_BETA_INVITE_SECRET` of at least 32 characters for private
   registration. Supply a public support address in `SHIELD_SUPPORT_EMAIL`.
   The database password is
   referenced from the database service. Keep automatic classifiers unset.

```text
DATABASE_URL=postgresql+psycopg2://detexis:${{shield-db.POSTGRES_PASSWORD}}@shield-db.railway.internal:5432/detexis
SCANNER_SERVICE_URL=http://shield-scanner.railway.internal:8001
PORT=8080
RETENTION_DAYS=7
SHIELD_ADVISORY_ML=1
SHIELD_DAILY_EVENTS=5000
SHIELD_DATABASE_PAUSE_MIB=160
INGEST_REQUESTS_PER_MINUTE=120
INGEST_EVENTS_PER_MINUTE=1200
```

From the Shield directory run
`python ops/railway/stage.py <new-outside-directory> --public` for open
registration. Omit `--public` for private registration. Stage to a new
directory outside the repository. From a CLI directory linked to this project
upload that directory with
`railway up <directory> --path-as-root --service shield-web --detach`.
Expose only web port 8080 through Railway HTTPS. Check the worker, maintenance
and private scanner messages in runtime logs. Verify /ready, /app, /app?join=1
and a signed-out 401 from /app/api/sites. Update the Netlify links, both
content policies and the landing browser test together if the origin changes.

For private registration only, issue an invitation with the local operator
shortcut or run `python -m app.invite` in the web container and enter the
intended email. Give the resulting one-use code privately to its owner. It
expires in 72 hours.


## Free service limits

Railway's Free plan includes $5 per workspace in resource usage each month,
up to three services, and one 0.5 GB volume. Services can sleep while idle and
deployments can queue during busy periods. It does not provide an uptime
guarantee. See the
[Railway Free plan](https://docs.railway.com/pricing/free-plan) and
[deployment pause behavior](https://docs.railway.com/deployments/reference#deployments-paused---limited-access).
Keep services on Free to avoid a paid subscription. Check the Railway workspace
billing page for the current plan and remaining allowance.

The web service runs request processing, local Redis and the event worker.
PostgreSQL and the scanner run separately. Ingest pauses at the configured
database size threshold. These limits support small, controlled use but do not
establish safe high-volume capacity. An encrypted backup does not prove a
successful restore. Do not describe this free configuration as 24/7.


## Backup and recovery

Use one private Railway bucket named `shield-backups`. Set the web service's
`SHIELD_BACKUP_BUCKET`, `SHIELD_BACKUP_ACCESS_KEY_ID`, `SHIELD_BACKUP_SECRET_ACCESS_KEY`
and `SHIELD_BACKUP_ENDPOINT` from its private references. Use the S3 API region
(`SHIELD_BACKUP_REGION=auto`) and only the public age X25519 recipient in
`SHIELD_BACKUP_RECIPIENT`. Keep the private identity off Railway.

At startup and hourly the web supervisor checks for a completed UTC daily
snapshot. Failures retry after 15 minutes. Monitor logs for backup failures.
The export excludes browser sessions, streams through age and has a 240 MiB
encrypted archive cap. A full download and SHA-256 comparison precede the
completion marker and deletion of verified copies aged seven days or more.
Interrupted, unmarked uploads need separate inspection. Check bucket usage.

From a Railway-linked folder, run `ops/railway/verify_cloud.ps1` by absolute
path with the CLI, Docker and Python (boto3 1.45.8 and pyrage 1.4.0).
Use the Windows profile holding `~/.detexis-shield/railway/restore-key.dpapi`.
The drill decrypts into that profile temporarily, restores into isolated
PostgreSQL 16 and removes the temporary database and dump. Update the expected
migration when changing schema. This never overwrites a live database.
Keep a separate encrypted offline recovery identity before retiring the PC.
The DPAPI file alone is insufficient on a new computer. Same-provider copies
do not cover loss of the Railway account.

Run `python ops/railway/acceptance.py --public` after public registration is
deployed. In private mode, omit the flag and provide the signing secret through
the trusted operator terminal. The script creates a temporary account on the
fixed service URL, sends synthetic events, checks incident creation, in-app
alert, review, export and queue drain, then deletes the account. It consumes a
small part of the daily event allowance.

## Limits

Redis is bound to loopback with 48 MB and no persistence. Restarting web
resets rate counters. Maintenance requeues pending scans and request events
from PostgreSQL. Orphaned scan job hashes have a two-minute handoff grace
period. The 160 MiB ingest pause is a soft threshold.
Watch volume use, including WAL. The existing Windows task covers only
the computer stack. The cloud app uses an optional outbound ClamAV connection
as described below. The web container does not load its own virus databases.

The single Railway API process runs maintenance on a dedicated thread with
its own database sessions. It waits for a successful pass before opening the
port. A stopped maintenance thread ends the API so the supervisor can restart
the service. Keep one API process and one replica. Redis and the queue worker
remain separate processes. Other deployments retain separate maintenance.

Check [Railway's free plan](https://docs.railway.com/pricing/free-plan) and
workspace usage. Background polling can consume credits even with no visitors.
From a linked directory pipe `railway usage --json` to
`python <path-to-Shield>/ops/railway/free_budget.py`. This read-only estimate
uses the current workspace spend and elapsed billing time to model 31 days
against $5. Recheck after a full week of representative usage. Verify the
actual allowance before relying on it. Short windows include deployment costs.
Before trial expiry check that the workspace will continue on Free and the
existing database volume will be retained. Run the restore drill before and
after any transition. The trial FAQ warns that trial volumes may be deleted.
Never upgrade or supply billing details to restore this pilot. If the free
monthly allowance runs out, services can stop until it resets.

## Operator-hosted ClamAV

The installed agent on the operator PC is `detexis-shield-av-agent`.
It opens an outbound encrypted WebSocket to the fixed Railway hostname.
There is no public ClamD port. The agent accepts a metadata probe or one
sample of at most 1 MiB. It cannot accept a remote command or a file path.
Files cross Railway and the operator machine. Only submit non-confidential
samples with permission. Each new selection requires consent.

The scanner, agent, Docker and internet connection must be running. Other
cloud features run independently. The agent reconnects with a bounded delay.
Each connection tries an in-memory harmless sample. Check the web logs for
`Private ClamAV link passed the harmless file check`. The signed-in analysis
page also checks signature age. The five-second UI cache does not authorize
scans. Stale signatures, a missing agent or an interrupted transfer produce
no clean verdict. A persistent connection can consume Railway credits.

On the installed PC, start Docker Desktop. Run this from the Shield directory.
It checks the loaded signature age and streams harmless text from the agent.
The repair switch starts the existing private containers if stopped. When
the engine is stale and newer signatures are already on disk, it asks
ClamD to reload them. It never disables freshness checks. Run without
the switch for a read-only check. Confirm the cloud link separately on
the signed-in analysis page.

```powershell
& ./ops/railway/check_clamav.ps1 -Repair
```

To suspend file transfers run `docker stop detexis-shield-av-agent`. To revoke
the connection, remove `SHIELD_AV_AGENT_SHA256` from shield-web and redeploy.
The private token stays in the local Docker volume `detexis-av-agent-auth`.
Do not export this volume or include it in the source archive.

For a fresh installation, use a read-only agent container on the existing
ClamAV egress network with no ports, no Docker socket and all capabilities
dropped. Use the same non-root Python runtime as the local API with
`websockets` 17.4, `app.malware` and `file_agent.py`. Start
`python -B -u file_agent.py` in /srv. Mount a private random 32-byte token
encoded as 64 lowercase hex characters at /run/secrets/agent, readable only
by UID 10001. Set SHIELD_CLOUD_HOST to the Railway web hostname without
scheme or path. Set only the SHA-256 hex digest of the ASCII token without
a trailing newline on Railway as SHIELD_AV_AGENT_SHA256. Leave CLAMAV_HOST
unset on the agent and on Railway. Use a single Railway web replica.

## Moving the scanner off the operator PC

Use an already funded or donated, trusted Linux Docker host with at least
4 GiB available for this stack, Docker Compose v2 and internet access.
Confirm authorization to process user uploads on that machine first.
This configuration creates no hosting account and opens no inbound port.
The agent uses the existing Railway endpoint and the engine updates
signatures over its own egress network. No production secret goes into a build.

1. Copy the repository checkout to that host. Transfer the current agent
   secret through a private channel into a file outside the checkout readable
   by container UID 10001 only (mode 0400 on a standard rootful Linux daemon).
   Never paste it in commands or source control. For a replacement token,
   update the matching Railway digest during cutover.
2. In the detexis-shield directory set
   `export SHIELD_AGENT_FILE=/absolute/private/path/agent`. Run
   `docker compose -f compose.remote-av.yml config -q` and
   `docker compose -f compose.remote-av.yml up -d --build clamav`.
   Wait for healthy status and fresh definitions. Check agent access with
   `docker compose -f compose.remote-av.yml run --rm --no-deps --build agent test -r /run/secrets/agent`.
3. Stop the old agent. Run `docker compose -f compose.remote-av.yml up -d agent`.
   Check the Railway harmless-file log and scan a harmless text file through
   the signed-in UI before switching off the PC. Only one agent should run.
4. To roll back, stop the new agent and start the previous agent with the
   matching token. Delete the unused host's secret and rotate the shared token
   after migration. Rebuild regularly for security updates.

The Compose definition and new agent image were tested locally. External
hosting and cutover require a separate authorized machine.

## Optional cloud file scans

The free [Threatless plan](https://trythreatless.com/pricing) advertises
five scans per clock hour across all keys and dashboard use. Keep this on
the free tier. Check the provider terms, data processing requirements and
[privacy policy](https://trythreatless.com/privacy) before activation.
Never send sensitive data. Keep the existing operator scanner separate.

Set SHIELD_THREATLESS_KEY as a secret on shield-web only. Never put the key
in browser code, Git, a build argument or logs. Redeploy and check the
signed-in analysis page. With no key, users can open the provider dashboard
separately. No sample is transferred through that link. To disable, unset the
variable, redeploy and revoke the key at the provider.

The cloud form requires consent per submission. Test with a harmless text
file you own. Shield sends a generic filename and no user identifiers in the
multipart request. Threatless can see the file, service address and key and
retains scan metadata. It does not return signature freshness. Operator
outages never trigger a transfer to Threatless. Malformed responses and
quota exhaustion return no verdict. The API contract is documented at
https://trythreatless.com/docs/api/scan-file.
