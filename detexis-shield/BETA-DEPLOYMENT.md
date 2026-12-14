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
Verify `/ready` and open `/app` through the public HTTPS address. The app should
show the invitation field. Check that a visitor with no valid invitation gets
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

## Pause public access

```powershell
tailscale funnel --bg --https=10000 off
docker @beta stop
```

Keep the beta database volume and `.beta.env`. Verify a backup and restore
with synthetic data before inviting the first participant. Keep live backups
private and separate from the local workspace's archives.
