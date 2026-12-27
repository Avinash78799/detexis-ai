# Railway pilot

This is a separate invitation-only deployment. Keep one web replica. The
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
   share a project network. Only accept trusted invitees.
4. For `shield-web`, set the variables below and a separate random
   `SHIELD_BETA_INVITE_SECRET` of at least 32 characters. Supply a public
   support address in `SHIELD_SUPPORT_EMAIL`. The database password is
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

From the Shield directory run `python ops/railway/stage.py <new-outside-directory>`.
From a CLI directory linked to this project upload that directory with
`railway up <directory> --path-as-root --service shield-web --detach`.
Expose only web port 8080 through Railway HTTPS. Check the worker, maintenance
and private scanner messages in runtime logs. Verify /ready, /app, /app?join=1
and a signed-out 401 from /app/api/sites. Update the Netlify links, both
content policies and the landing browser test together if the origin changes.

Issue an invitation with the local operator shortcut or run
`python -m app.invite` in the web container and enter the intended email.
Give the resulting one-use code privately to its owner. It expires in 72 hours.

## Limits

Redis is bound to loopback with 48 MB and no persistence. Restarting web
resets rate counters and can lose queued scans. Maintenance requeues pending
request events from PostgreSQL. The 160 MiB ingest pause is a soft threshold.
Watch volume use, including WAL, and make a private verified database backup
before relying on the cloud instance. The existing Windows task covers only
the computer stack. The cloud app uses an optional outbound ClamAV connection
as described below. The web container does not load its own virus databases.

Check [Railway's free plan](https://docs.railway.com/pricing/free-plan) and
workspace usage. Background polling can consume credits even with no visitors.
When the trial ends or its grant runs out, select Free and redeploy if required.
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

On the installed PC, use these commands after starting Docker Desktop.

```powershell
docker start detexis-shield-beta-clamav-1 detexis-shield-av-agent
docker logs --tail 5 detexis-shield-av-agent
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
