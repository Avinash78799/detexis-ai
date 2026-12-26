# Invite-only public beta

Run the beta as its own `detexis-shield-beta` Compose project. It starts with a
separate database, queue and workers. The scanner stays on a private Docker
network. The HTTP port listens on loopback for the host's HTTPS proxy.

This deployment uses the owner's computer and Tailscale Funnel's HTTPS address.
It is suitable for a small, free, non-commercial pilot. It is reachable while
the computer, Docker and Tailscale are running. Funnel supports ports 443, 8443
and 10000 and applies bandwidth limits. [Funnel documentation](https://tailscale.com/docs/features/tailscale-funnel)

## Recover an existing beta

This recovery command is for the installed seven-service beta including ClamAV.
For a base deployment without file analysis, use the original Compose project
and its exact override files. When Docker Desktop is running, use the existing
Funnel hostname without its port. Run this only when you want the beta online again.

```powershell
python tools/beta_ops.py resume --host your-machine.your-tailnet.ts.net
```

Use lowercase names. This command checks free space, project labels, network names
and port bindings before starting stopped containers. It preserves the existing
images and volumes, waits up to ten minutes for container health, then checks
the backup, queue, scanner, malware engine and HTTPS pages. A nonzero exit
requires attention. If the verified backup is overdue, run the backup command
below and repeat the check. This command does not create missing containers,
change Funnel settings or schedule automatic restarts after a manual stop.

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

## Check the beta and rehearse recovery

Run these commands from `detexis-shield` with Python 3.12 and Docker Desktop.
They target only the running `detexis-shield-beta` Compose project. Use
the hostname printed by Funnel, without the scheme, port or path.

```powershell
python tools/beta_ops.py backup
if ($LASTEXITCODE -ne 0) { throw "Review the backup failure before inviting users." }
$funnelHost = Read-Host 'Beta Funnel hostname'
python tools/beta_ops.py check --host $funnelHost
```

Run `backup` before upgrades and daily while hosting participants unless the
Windows schedule below is active. Run `check` before sending invitations
and after restarts.
Exit code 0 means the requested checks passed, 1 indicates issues in the
JSON report, and 2 means the command could not complete. Resolve any
issues before expanding the pilot.

- `backup` creates a PostgreSQL archive with browser sessions excluded.
  It compares the copied bytes with the source checksum, restores into a
  disposable offline container using the running database image, checks the
  migration, schema, indexes and constraints, then confirms zero sessions.
  A successful rehearsal writes a receipt tied to the database cluster and
  migration. It leaves the live database in place.
- `check` checks the newest archive against its checksum and receipt.
  It flags backups over 24 hours old, future dates and missing receipts.
  Copying a file does not refresh the timestamp. It also checks service health,
  port bindings, scanner availability, invitation settings, event limits,
  queue delays, storage and trusted HTTPS on port 10000. It requests the
  entry pages without credentials. A check from the host can use the private
  network route. Test the public link from another network before announcing it.
- Investigate failed jobs, pending events at least 120 seconds old, or free
  space below 2 GiB on either the project drive or the database filesystem.
  These are early warnings. Allow extra room for backups and restores.

Private archives default to `~/.detexis-shield/beta-backups`. To choose
a different private folder outside the checkout, pass the same
`--backup-dir` to both commands. Each snapshot has three files ending in
`.dump`, `.dump.sha256` and `.verified.json`. Keep them together.
These files contain sensitive data and are **unencrypted**. A receipt
records a local rehearsal. Anyone who can write all three files can
replace them. Restrict directory access, keep an encrypted copy off the
host and verify the copy using [the recovery guide](BACKUP-RESTORE.md).
Store the installation secrets separately. Manual archives never expire
automatically. Include them in your retention and deletion policy.

## Scheduled Windows backups

Run the installer once from the Shield checkout under the Windows account
that runs Docker Desktop. The task uses the selected Python installation
and the checkout directly. Keep both in trusted locations and check the
task after moving or updating them. Do not register it on an untrusted branch.

```powershell
$pythonw = python -c "from pathlib import Path; import sys; print(Path(sys.executable).with_name('pythonw.exe'))"
& .\tools\install_beta_backup.ps1 -Python $pythonw
$name = 'Detexis Shield - verified beta backup'
Get-ScheduledTaskInfo -TaskName $name
```

The task runs with limited rights while the owner is signed in. It checks
every two hours and catches up after a missed run. It cannot start Docker,
restart Shield, publish services, or upload archives. It uses the default
private backup folder. A valid manual or automatic backup less than 18 hours
old counts as fresh only for the current schema. After a migration the task
recognizes an older snapshot by checking the database fingerprint at its
recorded revision. It takes a new snapshot even if the previous one is only
minutes old. To run this check immediately after an upgrade, use
`python tools/beta_ops.py scheduled-backup`. Until the new restore succeeds,
the health check continues to report the missing current backup.

Before a manual or due scheduled backup, Shield requires 2 GiB plus three times
the database size on the project drive, backup drive, Docker temporary storage
and PostgreSQL data filesystem. This estimate assumes the default Docker volume
storage for the isolated restore. If a check fails, the run stops before dumping
or expiring archives. Check both Docker Desktop storage and Windows free space.

When due, the task checks disk space, creates a new dump, verifies its digest
and performs an isolated restore. Only a verified current backup permits
rotation. The task expires complete scheduled sets aged seven days or more
from this cluster at the current or an earlier supported schema revision.
It preserves manual backups. Offline time and failed checks can delay expiry.
Review foreign sets, newer revisions, partial files and damaged archives
manually. Never assume deletion of a live account removed its backup copies.

When the task returns to Ready, check LastTaskResult. Zero means success,
including a verified fresh backup. For a failure, run
`python tools/beta_ops.py scheduled-backup` in a terminal for diagnostics.
If the latest archive is invalid, preserve it for investigation, confirm
the database identity and clock, and run a manual verified backup.
After correcting the issue, check the scheduled task again.

To disable future runs, use
`Disable-ScheduledTask -TaskName 'Detexis Shield - verified beta backup'`.
This leaves stored backups untouched. Use `Enable-ScheduledTask` with
the same name to resume. Keep a separate encrypted off-device copy for
disk failure or loss of the computer.

## Invite a participant

Visitors can choose **Request an invitation** to open their email client.
Review requests manually. Reply privately to the same address after the
participant opts in. Include the public link ending in `/app?join=1#auth`
and a code generated in the running beta API. From the Shield directory run

```powershell
Read-Host 'Email for the invitation' | docker exec -i detexis-shield-beta-api-1 python -m app.invite
```

Each code is tied to the normalized email and expires after 72 hours.
Successful signup consumes it even if the participant later deletes the
account. A failed registration leaves it usable. Codes issued to the same
address in the same second are identical. Issuing another code later leaves
other unused codes valid. Never include codes in URLs or public posts.
Participants choose their own password and save their own recovery code.

Migration 0013 starts recording redemptions. If a previously used code
could still be valid at upgrade time, rotate the invitation secret and
recreate the API before reopening registration. This invalidates all
outstanding codes. Reissue invitations as needed.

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

## Optional signed-in file analysis

The installed beta uses an additional private Compose override with the isolated ClamAV service from docker-compose.malware.yml and a separate signature volume. Preserve this override when restarting or updating the installed instance. The base beta configuration alone leaves file analysis disabled. Use the supplied Windows launcher on the operator PC. It waits for container health and checks scanner readiness.

Run tools/beta_ops.py check with the beta host after updates. Expect file_scan to be ready on the scanner-enabled deployment. An unavailable or stale engine produces no file verdict. During updates wait for the signature reload before retrying. Only the API should have a host port. Never expose the ClamAV daemon.

The analysis page accepts one file up to 1 MiB per submission. It requires a session and CSRF token. The scanner runs on demand and does not inspect visitor uploads automatically. Six acceptance fixtures exercised harmless text, the standard EICAR test string, ZIP handling and archive inspection limits. This demonstrates signature matching and bounded handling, without measuring field detection rates.
