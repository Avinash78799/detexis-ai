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

Generate a code for the email address they want to use. Send it to that
participant privately after they opt in. They create their own password and
save their recovery code. The operator does not need either of those values.

```powershell
$email = Read-Host 'Email for the invitation'
docker @beta exec -T api python -c 'import os,sys; from app.accounts import beta_invite; print(beta_invite(sys.argv[1].strip().lower(),os.environ["SHIELD_BETA_INVITE_SECRET"]))' $email
```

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
