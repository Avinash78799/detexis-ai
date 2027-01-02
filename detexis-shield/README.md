# Detexis Shield

A monitor-only website security sensor, detection backend and authenticated HTMX
dashboard. The Python SDK supports FastAPI/Starlette and Flask, redacts named
sensitive query parameters, hashes IPs per site/day, and sends bounded batches in
the background. It never blocks a website request on a detection decision.

```mermaid
flowchart LR
    Website --> SDK[ASGI / WSGI sensor]
    SDK --> API[Authenticated ingest + site budgets]
    API --> DB[(PostgreSQL: pending events)]
    API --> RQ[Redis / RQ]
    RQ --> Worker[Rules + optional ML + correlation]
    Worker --> DB
    DB --> UI[Authenticated HTMX feed]
    DB --> Outbox[Notification outbox]
    Verified[Verified domain] --> Scanner[Isolated, pinned-IP scanner]
```

## Start using Shield

Open the [workspace](https://shield-web-production-5ef01a1c.up.railway.app/app)
and select **Create account**. Public registration does not need an invitation.
Save your private recovery code when it is shown. Email is the account name.
[Email verification and password resets](ACCOUNT-RECOVERY.md) appear only when a sender is configured.

For a FastAPI, Starlette or Flask service, add a hostname you control and
choose **Request monitoring and domain scans**. Save the sensor API key and
salt in your server's secret settings, follow the [sensor installation guide](https://shield-web-production-5ef01a1c.up.railway.app/app/install),
then check for a heartbeat after visiting your site. For a static site, choose
**Domain scans only** and complete ownership verification. Static scans check
public configuration when the scan runs. They do not monitor visitor requests.

Shield records and alerts. It does not block requests. Each workspace can ingest
up to 5,000 sensor events per UTC day. Rule and correlation alerts are active.
ML scores are advisory and do not create automatic alerts. Hosted file analysis
needs a configured scanning provider or operator scanner. The standalone browser
hash checker compares exact known hashes and cannot establish that a file is safe.

Shield is hosted on Railway. Public signup does not promise permanent always-on
hosting. Free hosting can sleep while idle or wait in the deployment queue. Check the
workspace's Railway billing page before treating hosting as $0. On Railway's
documented Free plan, the monthly allowance is $5 of resource usage, across
up to three services and one 0.5 GB volume. Read the
[deployment limits](ops/railway/README.md).

## Connect a static website

1. Open the [workspace](https://shield-web-production-5ef01a1c.up.railway.app/app).
   Add a hostname you control and choose **Domain scans only**. No sensor
   credentials are issued. Static sites support verified domain checks
   without continuous request monitoring.
2. Select **Generate new proof**. Download the ZIP before leaving the page.
   Extract it into the published site root. For Vite, extract it into
   `public/` before building. The output must include
   `dist/.well-known/detexis-shield.txt` alongside your existing site.
   Alternatively, publish the displayed DNS TXT record.
3. Publish the complete site to the existing hosting project. Uploading the
   proof ZIP alone would omit the site. Use **Open the public proof file**
   to check the exact URL. A homepage indicates an SPA rewrite and a 404
   indicates a missing file. Keep the file in future deployments.
4. Select **Confirm published proof**, then **Run security scan**.
   Reconfirm an expired proof without replacing it. Generating a replacement
   invalidates the prior value.

Browser tests use temporary state and intercept network routes. Install
Playwright and Chrome, then run
`python -m pytest tests/test_static_onboarding_browser.py tests/test_public_journey.py`.
The public browser journey covers signup, recovery-code display, sensor key
issuance, session persistence, logout, sign-in and account removal in a
simulated browser. The production acceptance script uses synthetic data and
deletes its temporary account.

## Run and test

For the live hosted service, see [Railway deployment](ops/railway/README.md)
and the [public registration release procedure](ops/railway/PUBLIC_SIGNUP.md).
The separate [private registration guide](BETA-DEPLOYMENT.md) applies to local
deployments or operator-issued invitation codes, not the current public signup.

To use your computer as the host, follow [COMPUTER-HOSTING.md](COMPUTER-HOSTING.md).
It provides a separate persistent instance, private credentials, status/log/backup
commands and HTTPS-access guidance. The commands below are for development.

Use Python 3.12. From this directory:

```sh
python -m pip install -r requirements-dev.txt -e sensor-sdk
python -m pytest -q -p no:cacheprovider
docker compose up --build -d
docker compose exec api python create_site.py demo.local
```

Save the printed API key and site salt. See [DEPLOYMENT.md](DEPLOYMENT.md) for
local setup, workers, TLS, alerts, ownership verification and deployment.
See [SENSOR.md](SENSOR.md) for exact sensor coverage, installation examples,
privacy limits, measurements and features that remain on the roadmap.
The existing app at https://detexis.vercel.app/ remains the separate legacy app.

## Implemented

- Site-key authentication, hashed secrets, tenant-scoped event idempotency,
  bounded ingest bodies, atomic Redis request/event budgets and Alembic migrations.
- ASGI/WSGI sensors with bounded buffers, retries/backoff, validated configuration
  refresh, heartbeat, redaction and [shared URL features](FEATURES.md).
- RQ processing with durable pending-row recovery, 12 heuristic rules, CWE/OWASP
  tags, and three positive/three negative cases per rule.
- Incident grouping, receive-time ordering for reconnaissance and exploit
  indicators, repeated-failure and flood correlations,
  seven-day same-hour baselines, notification outbox and retention maintenance.
- Authenticated, escaped HTMX event/incident feed and site-isolation tests.
- Verified-domain scanner with pinned public IPs, redirect checks, time/size caps,
  TLS/header/session-cookie/file/DNS-policy checks and isolated-container setup.
- ML training/evaluation tooling for logistic regression or XGBoost, chronological
  session separation, independent-dataset evaluation, FPR confidence bounds,
  artifact schema/version checks, optional SHAP reasons and rule fallback.
  **No real-data model or production FPR result is bundled.**

## Evidence and limits

[STATUS.md](STATUS.md) separates implemented code from live acceptance evidence.
Unit tests do not establish production throughput, scanner isolation on a host,
notification delivery, real classifier performance or a real-site monitoring count.

The SDK targets persistent Python workers; it is not a validated Vercel-function
sensor. It records URL-derived features, not request bodies. Keys currently grant
both telemetry and dashboard access for their site; user accounts and finer scopes
are future work. A canary/scanner hit is a signal needing review, not proof of an
attacker. Daily IP hashes do not establish account identity or credential stuffing.

Read the [threat model](THREAT-MODEL.md), [retry contract](RETRIES.md),
[ML data/evaluation requirements](ml/README.md) and [demo runbook](DEMO.md).
