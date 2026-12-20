import pytest


def test_one_session_can_have_multiple_flags(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from evaluate_sessions import summarize

    line = '[03/Jan/2025:10:00:00 +0000] "GET /page HTTP/1.1"'
    rows = [
        dict(data_type="session", is_attack=False, label=0, logs=[line, line]),
        dict(data_type="session", is_attack=False, label=0, logs=["no HTTP/target"]),
        dict(data_type="individual_attack", is_attack=True, label=1, logs=[line]),
    ]
    report = summarize(rows, lambda url: url == "/page")
    assert report["normal_session_request_flags"] == 2
    assert report["normal_session_flagged"] == report["normal_session_scored"] == 1
    assert report["normal_session_skipped"] == report["attack_record_flagged"] == 1
    assert "/page" not in str(report)
    with pytest.raises(ValueError):
        summarize([dict(rows[0], is_attack=True)])


def test_incomplete_shards_are_rejected(monkeypatch, tmp_path):
    monkeypatch.syspath_prepend("ml")
    from evaluate_sessions import records

    with pytest.raises(ValueError):
        list(records(tmp_path))


def test_proxy_windows_sort_and_split_only_after_idle_gap(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from evaluate_proxy_groups import groups

    assert list(groups([(3601,), (1800,), (0,)])) == [[(0,), (1800,)], [(3601,)]]
