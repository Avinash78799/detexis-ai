"""Defensive regression fixtures, never sent to external systems."""
from itertools import combinations
from urllib.parse import urlencode

import pytest

from app.login_risk import SIGNALS, login_findings
from app.rules import evaluate, missing_path
from app.worker import process_batch
from app.db import SessionLocal
from app.models import Event
from test_pipeline import seed
from test_smoke import make_site


@pytest.mark.parametrize("fields", [
    {"code": "intro", "title": "exec() documentation"},
    {"q": "reports../2026"},
    {"title": "JavaScript: a practical guide"},
    {"q": "<script-template>"},
    {"q": "<img data-onload=summary>"},
    {"q": "<img src=photo onerror=''>"},
])
def test_benign_fields_do_not_create_evidence(fields):
    assert evaluate("/search", urlencode(fields)) == []


def test_encoded_fields_stay_independent_and_keep_evidence():
    assert "xss" in {f.rule_id for f in evaluate("/", urlencode({"q": "<div onload="}))}
    assert not evaluate("/", urlencode({"q": "<div", "more": " onload=example>"}))
    assert "sqli_boolean" in {f.rule_id for f in evaluate("/", "q=or+(1=1)")}
    assert "sqli_union" in {f.rule_id for f in evaluate("/", "q=union+distinct+select")}
    assert not evaluate("/", "q=or+(1=2)")
    assert not evaluate("/", "q=union+distinct+members")
    assert not evaluate("/docs", "code=intro&section=exec%28%29")
    assert "code_execution_probe" in {f.rule_id for f in evaluate("/", "code=exec%28%29")}
    assert "path_traversal" in {f.rule_id for f in evaluate("/", "file=%252E%252E%252Fconfig")}
    assert "sensitive_path" in {f.rule_id for f in evaluate("/%2Eenv")}
    assert "sqli_union" in {f.rule_id for f in evaluate("/", "q=union%2520select")}
    assert not evaluate("/", "a=union&b=select")


def test_rotating_asset_hashes_do_not_inflate_enumeration():
    assert missing_path("GET", 404, "/img/123abcdef456abcd") == missing_path("GET", 404, "/img/123ffffedeeeddcc")


@pytest.mark.parametrize("path", ["/sign-in", "/Account/Login/", "/account/sign-in", "/api/auth/login", "/blog/wp-login.php"])
def test_login_counting_and_classification_agree(path, isolated_redis):
    site, _ = make_site("alias-login.example")
    ids = [seed(site, path, method="POST", status=401) for _ in range(10)]
    process_batch(site, ids, isolated_redis)
    with SessionLocal() as db:
        assert not db.get(Event, (ids[-2], site)).findings
        assert "login_brute_force" in {f["rule_id"] for f in db.get(Event, (ids[-1], site)).findings}


@pytest.mark.parametrize("count", range(5))
def test_login_risk_combinations_and_duplicates(count):
    for group in combinations(SIGNALS, count):
        flags = ["auth_success", *group, *group]
        found = login_findings(flags, 200)
        assert sum(h["severity"] == "medium" for h in found) == count
        assert sum(h["rule_id"] == "possible_account_takeover" for h in found) == int(count >= 2)
        assert not login_findings(flags, 401)
        assert not login_findings(list(group), 200)
