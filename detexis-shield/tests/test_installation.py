from html.parser import HTMLParser
from types import SimpleNamespace

from fastapi.testclient import TestClient
from app.main import app


class Examples(HTMLParser):
    def __init__(self):
        super().__init__()
        self.current = None
        self.snippets = {}

    def handle_starttag(self, tag, attrs):
        if tag == "pre":
            self.current = dict(attrs).get("data-python")
            if self.current:
                self.snippets[self.current] = ""

    def handle_endtag(self, tag):
        if tag == "pre":
            self.current = None

    def handle_data(self, data):
        if self.current:
            self.snippets[self.current] += data


def test_published_installation_examples_run_and_emit_redacted_events(monkeypatch):
    client = TestClient(app)
    workspace = client.get("/app")
    page = client.get("/app/install")
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert "SDK 0.1.7" in page.text
    assert "optional connection checker" in page.text
    assert '<a href="/app/data">data handling and current retention</a>' in page.text
    assert "Default event retention is 30 days" not in page.text
    assert "@47248f309660d9d3128e102421a7423893ea01ae#subdirectory=" in page.text

    examples = Examples()
    examples.feed(page.text)
    assert set(examples.snippets) == {"fastapi", "flask"}
    assert (
        workspace.text.index('id="site-form"')
        < workspace.text.index('id="installation"')
        < workspace.text.index('id="sites-heading"')
    )
    assert 'href="/app/install#prepare" target="_blank" rel="noopener"' in workspace.text
    for framework in examples.snippets:
        assert f'href="/app/install#{framework}" target="_blank" rel="noopener"' in workspace.text
        assert f'<h3 id="{framework}">' in page.text
    for key, value in {"SHIELD_URL": "https://shield.example", "SHIELD_API_KEY": "dxs_test_synthetic",
                       "SHIELD_SALT": "synthetic-stable-site-salt", "SHIELD_CA_FILE": "fixture-root.crt"}.items():
        monkeypatch.setenv(key, value)
    events, configurations = [], []

    def sender(api_url, api_key, **kwargs):
        configurations.append((api_url, api_key, kwargs["outage_retry_window"], kwargs["ca_file"]))
        return SimpleNamespace(submit=events.append)

    monkeypatch.setattr("detexis_shield.middleware.ShieldClient", sender)
    for framework, snippet in examples.snippets.items():
        namespace = {"__name__": "__main__"}
        exec(compile(snippet, f"install-{framework}.py", "exec"), namespace)
        example = namespace["app"]
        if framework == "fastapi":
            with TestClient(example) as browser:
                response = browser.get("/?password=never-send-this-value&credentials%5Bpassword%5D=nested-private-value")
        else:
            with example.test_client() as browser:
                response = browser.get("/?password=never-send-this-value&credentials%5Bpassword%5D=nested-private-value")
                response.close()
        assert response.status_code == 200
        assert events[-1]["path"] == "/"
        assert events[-1]["status"] == 200
        assert "never-send-this-value" not in str(events[-1])
        assert "nested-private-value" not in str(events[-1])
    assert len(events) == 2
    assert configurations == [("https://shield.example", "dxs_test_synthetic", 30, "fixture-root.crt")] * 2


def test_public_data_guide_renders_without_an_account():
    page = TestClient(app).get("/app/data")
    assert page.status_code == 200
    assert "Data handling" in page.text
    assert 'href="/app#delete-account"' in page.text
    assert "current password and an explicit confirmation" in page.text
    assert "Download a monitoring summary from your signed-in site dashboard" in page.text
    assert "Contact the deployment operator for other export requests" in page.text
    assert page.headers["cache-control"] == "no-store"


def test_public_data_guide_reports_recent_retention_and_stays_available_when_offline(isolated_redis, monkeypatch):
    from redis.exceptions import ConnectionError
    from app.maintenance_health import RETENTION_STATUS_KEY, record_success

    with TestClient(app) as client:
        record_success(isolated_redis, 7)
        page = client.get("/app/data")
        assert "latest successful maintenance cycle used a 7-day telemetry retention window" in page.text
        isolated_redis.expire(RETENTION_STATUS_KEY, -1)
        assert "Shield has no recent retention report" in client.get("/app/data").text

        def offline(*_args):
            raise ConnectionError("Synthetic Redis outage")

        monkeypatch.setattr(isolated_redis, "get", offline)
        page = client.get("/app/data")
        assert page.status_code == 200
        assert "Shield has no recent retention report" in page.text


def test_operator_contact_is_optional_validated_and_visible_without_signin(monkeypatch):
    monkeypatch.setenv("SHIELD_SUPPORT_EMAIL", "shield.org787@gmail.com")
    with TestClient(app) as client:
        for path in ["/app", "/app/data"]:
            assert 'href="mailto:shield.org787@gmail.com"' in client.get(path).text
        for address in ["", "bad@example.test?subject=injected", 'x@example.test\" onclick="bad()']:
            monkeypatch.setenv("SHIELD_SUPPORT_EMAIL", address)
            page = client.get("/app/data")
            assert 'href="mailto:' not in page.text
            assert "support contact has not been configured" in page.text


def test_download_matches_install_command_and_reviewed_sensor_sources():
    import hashlib
    from pathlib import Path
    from zipfile import ZipFile

    page = TestClient(app).get("/app/install")
    wheel = Path("netlify-site/downloads/detexis_shield-0.1.10-py3-none-any.whl")
    sha = hashlib.sha256(wheel.read_bytes()).hexdigest()
    expected = f'https://detexis-shield.netlify.app/downloads/{wheel.name}#sha256={sha}'
    assert f'python -m pip install --upgrade "{expected}"' in page.text
    landing = Path("netlify-site/index.html").read_text(encoding="utf-8")
    assert landing.count(f'python -m pip install --upgrade "{expected}"') == 2
    public, workspace = Examples(), Examples()
    public.feed(landing)
    workspace.feed(page.text)
    assert set(public.snippets) == {"fastapi", "flask"}
    for framework, snippet in public.snippets.items():
        compile(snippet, framework, "exec")
        assert all(line in workspace.snippets[framework].splitlines() for line in snippet.splitlines())
    assert 'src="/static/install.js?v=' in page.text
    assert 'expose_event_id=True' in page.text
    examples = Examples()
    examples.feed(page.text)
    assert all("expose_event_id" not in code for code in examples.snippets.values())
    with ZipFile(wheel) as archive:
        sources = {p.as_posix().split("/", 1)[1]: p for p in Path("sensor-sdk/detexis_shield").glob("*.py")}
        info = "detexis_shield-0.1.10.dist-info/"
        assert set(archive.namelist()) == set(sources) | {
            info + name for name in ("METADATA", "RECORD", "WHEEL", "top_level.txt")}
        assert len(archive.namelist()) == len(set(archive.namelist()))
        for name, source in sources.items():
            assert archive.read(name).decode().splitlines() == source.read_text(encoding="utf-8").splitlines()


def test_published_performance_matches_packaged_report():
    import json
    from pathlib import Path

    root = Path("netlify-site")
    page = (root / "index.html").read_text(encoding="utf-8")
    report = json.loads((root / "downloads/sdk-0.1.7-benchmark.json").read_text())
    assert report["sdk"]["version"] == "0.1.7" and report["sdk"]["matches_checkout"]
    profiles = [p for case in report["cases"] for p in case["profiles"].values()]
    assert len(profiles) == 12 and all(p["samples"] == 400 for p in profiles)
    assert "<dd>4,800</dd>" in page
    for metric in ("median_ms", "p95_ms"):
        peak = max(p["paired_added_latency"][metric] for p in profiles)
        assert f"<dd>{peak:.3f} <span>ms</span></dd>" in page
