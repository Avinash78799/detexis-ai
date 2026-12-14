# Invite-only public beta

Run the beta as its own `detexis-shield-beta` Compose project. It starts with a
separate database, queue and workers. The scanner stays on a private Docker
network. The HTTP port listens on loopback for the host's HTTPS proxy.

This deployment uses the owner's computer and Tailscale Funnel's HTTPS address.
It is suitable for a small, free, non-commercial pilot. It is reachable while
the computer, Docker and Tailscale are running. Funnel supports ports 443, 8443
and 10000 and applies bandwidth limits. [Funnel documentation](https://tailscale.com/docs/features/tailscale-funnel)

## Start the beta project

Create `.beta.env` in this directory with independent, randomly generated
database and invite secrets. Keep the file with the private recovery material.
`SHIELD_SUPPORT_EMAIL` is the public contact address.

```dotenv
POSTGRES_PASSWORD=<64 random hexadecimal characters>
SHIELD_BETA_INVITE_SECRET=<a different 64-character random secret>
SHIELD_SUPPORT_EMAIL=<public operator email>
```

```powershell
$beta = @('compose', '-p', 'detexis-shield-beta', '--env-file', '.beta.env',
          '-f', 'docker-compose.yml', '-f', 'docker-compose.beta.yml')
docker @beta config --quiet
docker @beta up --build -d --wait
tailscale funnel --bg --https=10000 http://127.0.0.1:18088
```

Use an unused public HTTPS port. Keep any existing Funnel mappings intact.
Verify `/ready` and open `/app` through the public HTTPS address. Choose **Use invitation** to see the registration form. Check that a visitor with no valid invitation gets
an HTTP 403 when attempting registration. The database, queue and scanner should
have no published ports. [Funnel CLI reference](https://tailscale.com/docs/reference/tailscale-cli/funnel)

## Invite a participant

Visitors can choose **Request an invitation** to open their email client.
Review requests manually. Reply privately to the same address after the
participant opts in. Include the public link ending in `/app?join=1#auth`
and a code generated in the running beta API. From the Shield directory run

```powershell
Read-Host 'Email for the invitation' | docker exec -i detexis-shield-beta-api-1 python -m app.invite
```

Codes expire after 72 hours. The code is tied to the normalized email. Anyone
with the code and address can register while it is valid if the account does
not exist, including after deletion. Issuing another code does not revoke the
first one. Rotating the invitation secret and recreating the API invalidates
all open invitations. Invitations issued before the time-limited format need
to be reissued. Never include codes in URLs or public posts. Participants
choose their own password and save their own recovery code.

Invite holders can add their own websites. Static sites can start with domain
scans after proving ownership. Request monitoring uses the Python SDK on a
persistent application server. Shield reports findings and alerts. The beta
operates in monitor mode and lets owners review and remove their own data.

## Traffic and storage limits

The beta accepts 120 ingest requests and 1,200 submitted events per site in a
60-second window. The limits count retries. The daily allowance is separate.
`SHIELD_DAILY_EVENTS=5000` limits retained events received since midnight UTC
across the owner's websites. It uses server receipt time. Retrying an accepted
event ID on the same site uses no additional daily allowance. Deleting a site
removes its stored events from the count. A new batch that would exceed the
allowance gets HTTP 429 with a wait until midnight. No part of it is stored.
The workspace shows usage when alerts refresh. The site dashboard also updates
usage as the feed refreshes. Heartbeats alone cannot prove continuous coverage.

`SHIELD_DATABASE_PAUSE_MIB=512` pauses new event ingestion with HTTP 503 when
PostgreSQL reports that the beta database has reached 512 MiB. This threshold
leaves room for other work. It is a soft stop, not a disk quota. Concurrent
writes, pending jobs, logs, WAL, Docker images and backups can still consume
space. Check Windows free space separately from the Linux VM. Before inviting
another site, inspect both with PowerShell.

```powershell
Get-PSDrive -Name C | Select-Object Free
docker exec detexis-shield-beta-db-1 psql -U detexis -d detexis -c 'SELECT pg_size_pretty(pg_database_size(current_database()));'
```

If storage pauses, stop onboarding, check retention and backups, and free
space or expand storage before adjusting the threshold. PostgreSQL can reuse
space after deletion without shrinking database files. The pause may persist
after cleanup. Changes to the API environment require recreating the API with
the deployment's original Compose files and overrides. Other installations
leave these two optional limits unset. The SDK drops batches after its bounded
retry window, so report potential monitoring gaps to participants.

## Pause public access

```powershell
tailscale funnel --bg --https=10000 off
docker @beta stop
```

Keep the beta database volume and `.beta.env`. Verify a backup and restore
with synthetic data before inviting the first participant. Keep live backups
private and separate from the local workspace's archives.
