import hashlib
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def test_clean_day_reports_only_aggregate_counts(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path("ml").resolve()))
    import audit_biblio_clean

    path = tmp_path / "biblio-2017-02-18.cl"
    contents = (b'[02-18-A001234]\tGET\t/library?auth.token=private-fixture\tHTTP/1.1"\t200\t321\r\n'
                b"[02-18-S001235]\tGET\t/another\tHTTP/1.1\t204\t-\n"
                b"[02-18-A001236]\tGET\t/caf\xe9\tHTTP/1.1\t200\t15\n")
    path.write_bytes(contents)
    observed = []

    def detector(path, query, *, status):
        observed.append((path, query, status))
        return [SimpleNamespace(rule_id="fixture")] if len(observed) == 1 else []

    monkeypatch.setattr(audit_biblio_clean, "evaluate", detector)
    report = audit_biblio_clean.audit(path)
    assert report["source_sha256"] == hashlib.sha256(contents).hexdigest()
    assert report["source_records"] == 3
    assert report["projected_requests"] == 2
    assert report["matching_requests"] == 1
    assert report["rule_matches"] == {"fixture": 1}
    assert report["excluded_requests"] == {"non_ascii_requires_byte_review": 1}
    assert report["observed_clean_match_rate"] == 0.5
    assert not report["release_evidence"]
    assert observed == [("/library", "auth.token=%5BREDACTED%5D", 200), ("/another", "", 204)]
    assert not any(secret in json.dumps(report) for secret in ("/library", "private-fixture", "A001234"))


def test_rejects_wrong_request_day_and_non_clean_file(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend(str(Path("ml").resolve()))
    import audit_biblio_clean

    with pytest.raises(ValueError, match="CLEAN .cl"):
        audit_biblio_clean.audit(tmp_path / "biblio-2017-02-18.raw")
    path = tmp_path / "biblio-2017-02-18.cl"
    path.write_bytes(b"[02-19-A001234]\tGET\t/library\tHTTP/1.1\t200\t321\n")
    with pytest.raises(ValueError, match="offset 0: invalid CLEAN record metadata"):
        audit_biblio_clean.audit(path)
