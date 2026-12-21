import asyncio
import io
from unittest.mock import Mock

import pytest

from detexis_shield import ShieldMiddleware, ShieldWSGIMiddleware
from detexis_shield.form_check import FLAG, FormCheck, LIMIT, inspect_form

MEDIA = "application/x-www-form-urlencoded"
DATA = b"message=example%3Bwhoami&password=never-send-this"


@pytest.fixture
def sink(monkeypatch):
    client = Mock()
    monkeypatch.setattr("detexis_shield.middleware.ShieldClient", lambda *a, **k: client)
    return client


@pytest.mark.parametrize("data", [
    b"q=dogs%3B+cat+food", b"q=normal+text", b"command=help", b"password=example%3Bwhoami",
    b"user%5Btoken%5D=example%3Bwhoami", b"q=normal&cat=books", b"a=" * (LIMIT + 1),
    b"q=example%3Bwhoami" + b"&a=x" * 51,
])
def test_input_limits_and_sensitive_names(data):
    assert not inspect_form(data)


@pytest.mark.parametrize("enabled,read,expected", [(False, True, []), (True, False, []), (True, True, [FLAG])])
def test_asgi_observes_only_consumed_chunks(sink, enabled, read, expected):
    chunks = [dict(type="http.request", body=DATA[:12], more_body=True),
              dict(type="http.request", body=DATA[12:])]
    async def receive():
        return chunks.pop(0)
    async def app(scope, receive, send):
        if read:
            assert (await receive())["body"] + (await receive())["body"] == DATA

    sensor = ShieldMiddleware(app, "http://unused", "key", "salt", inspect_forms=enabled)
    asyncio.run(sensor(dict(type="http", method="POST", headers=[(b"content-type", MEDIA.encode())]), receive, None))
    assert len(chunks) == (0 if read else 2)
    event = sink.submit.call_args.args[0]
    assert event["flags"] == expected
    assert "never-send-this" not in str(event) and "whoami" not in str(event)


def test_partial_overflow_and_faults_fail_open(monkeypatch):
    for chunk in (DATA[:-1], DATA + b"x"):
        check = FormCheck(len(DATA))
        check.observe(chunk, final=True)
        assert not check.flagged and not check.data
    check = FormCheck(None)
    check.observe(b"x" * (LIMIT+1), final=False)
    assert check.done and not check.data
    monkeypatch.setattr("detexis_shield.form_check.inspect_form", Mock(side_effect=RuntimeError))
    check = FormCheck(len(DATA))
    check.observe(DATA)
    assert not check.flagged and not check.data


def test_wsgi_host_controls_read_and_original_stream(sink):
    stream = io.BytesIO(DATA)
    def app(env, start_response):
        assert stream.tell() == 0
        target = bytearray(len(DATA))
        assert env["wsgi.input"].readinto(target) == len(DATA)
        assert target == DATA
        start_response("200 OK", [])
        return [b"ok"]

    env = {"wsgi.input": stream, "REQUEST_METHOD": "POST", "CONTENT_TYPE": MEDIA,
           "CONTENT_LENGTH": str(len(DATA))}
    sensor = ShieldWSGIMiddleware(app, "http://unused", "key", "salt", inspect_forms=True)
    assert list(sensor(env, lambda *args: None)) == [b"ok"]
    assert env["wsgi.input"] is stream
    event = sink.submit.call_args.args[0]
    assert event["flags"] == [FLAG] and "whoami" not in str(event)
