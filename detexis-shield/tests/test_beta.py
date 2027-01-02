import io
import re

import pytest
from fastapi.testclient import TestClient

from app import accounts, invite
from app.main import app

SECRET = "synthetic-test-only-beta-invite-secret"
EMAIL = "pilot@example.test"


def test_cloud_notice_is_distinct_from_computer_hosting(monkeypatch):
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", SECRET)
    monkeypatch.setenv("SHIELD_HOSTING", "railway")
    with TestClient(app) as client:
        page = client.get("/app").text
        assert "Monitoring can pause" in page and "operator’s computer" not in page
        assert "no scheduled backup of this cloud database" in client.get("/app/data").text
        monkeypatch.delenv("SHIELD_HOSTING")
        assert "operator’s computer" in client.get("/app").text


def test_operator_invite_expires_and_cannot_be_extended(monkeypatch, capsys):
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", SECRET)
    monkeypatch.setattr("sys.stdin", io.StringIO("  Pilot@EXAMPLE.test\n"))
    now = 1800000000
    monkeypatch.setattr(accounts.time, "time", lambda: now)
    invite.main()
    code = capsys.readouterr().out.strip()
    assert re.fullmatch("[0-9a-f]{64}", code)
    assert accounts.valid_invite(EMAIL, SECRET, code)
    assert not accounts.valid_invite(EMAIL, SECRET + "rotated", code)
    assert not accounts.valid_invite(EMAIL, "short", code)
    now -= 1
    assert not accounts.valid_invite(EMAIL, SECRET, code)
    now += 72 * 3600
    assert accounts.valid_invite(EMAIL, SECRET, code)
    assert not accounts.valid_invite(EMAIL, SECRET, f"{now:08x}" + code[8:])
    now += 1
    assert not accounts.valid_invite(EMAIL, SECRET, code)


@pytest.mark.parametrize("secret,address", [("", EMAIL), ("small", EMAIL), (SECRET, "invalid"), (SECRET, "x" * 260 + EMAIL)])
def test_operator_refuses_invalid_inputs(monkeypatch, capsys, secret, address):
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", secret)
    monkeypatch.setattr("sys.stdin", io.StringIO(address))
    with pytest.raises(SystemExit):
        invite.main()
    assert not capsys.readouterr().out


def test_beta_entry_separates_signup_and_login_and_disables_plain_form_submission(monkeypatch):
    monkeypatch.setenv("SHIELD_BETA_INVITE_SECRET", SECRET)
    monkeypatch.setenv("SHIELD_SUPPORT_EMAIL", "contact@example.test")
    with TestClient(app) as client:
        login = client.get("/app")
        join = client.get("/app?join=1")
        for page in (login, join):
            assert "form-action 'self'" in page.headers["content-security-policy"]
            assert '<fieldset id="auth-controls" disabled>' in page.text
            assert all('method="post"' in form for form in re.findall("<form [^>]+>", page.text))
            assert "mailto:contact@example.test?subject=" in page.text
            assert "Choose how to connect" in page.text
            assert SECRET not in page.text
        assert "Use invitation" in login.text and "invite_code" not in login.text
        assert 'value="register"' not in login.text
        assert 'value="login"' not in join.text
        assert 'name="invite_code"' in join.text and "72 hours" in join.text
        monkeypatch.delenv("SHIELD_BETA_INVITE_SECRET")
        local = client.get("/app?join=1").text
        assert "invite_code" not in local and 'value="register"' in local
        assert "Request an invitation" not in local


def test_data_notice_tracks_file_engine(monkeypatch):
    with TestClient(app) as client:
        monkeypatch.delenv("CLAMAV_HOST", raising=False)
        assert "File scanning is disabled" in client.get("/app/data").text
        monkeypatch.setenv("CLAMAV_HOST", "clamav")
        assert "Files up to 1 MiB" in client.get("/app/data").text
