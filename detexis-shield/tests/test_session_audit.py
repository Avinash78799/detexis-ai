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


def test_url_visibility_groups_repeated_requests_and_discards_raw_targets(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from atlas_visibility import audit, signature

    line = '[03/Jan/2025:10:00:00 +0000] "GET /private HTTP/1.1"'
    normal = dict(data_type="session", is_attack=False, label=0, logs=[line, line])
    attack = dict(data_type="individual_attack", is_attack=True, label=1, logs=[line])
    report = audit([normal] * 381 + [attack])
    assert report["counts"]["normal_http_sessions"] == 381
    assert report["normal_requests"] == 762
    assert report["bounds"]["optimistic_max_detections"] == 0
    assert not report["alert_eligible"] and "/private" not in str(report)
    assert signature("/?password=first") == signature("/?password=second")
    with pytest.raises(ValueError, match="labels"):
        audit([dict(attack, label=0)])


def test_paired_visibility_scores_distinct_vectors_then_restores_counts(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from atlas_visibility import audit

    line = '[03/Jan/2025:10:00:00 +0000] "GET /page HTTP/1.1"'
    other = line.replace("/page", "/other")
    normal = dict(data_type="session", is_attack=False, label=0, logs=[line])
    attack = dict(data_type="individual_attack", is_attack=True, label=1, logs=[line])
    rows = [normal] * 381 + [dict(normal, logs=[other, other]), attack, dict(attack, logs=[other])]
    report = audit(rows, encode=str, classify=lambda keys: [k == "/other" for k in keys])
    assert report["paired"] == {"detected_attack_requests": 1, "request_recall": .5,
                               "flagged_normal_requests": 2, "flagged_normal_sessions": 1}
    with pytest.raises(ValueError):
        audit(rows, encode=str, classify=lambda keys: [True])


def test_url_visibility_bounds_allow_overlap_but_never_exceed_the_budget(monkeypatch):
    from collections import Counter
    from itertools import combinations
    monkeypatch.syspath_prepend("ml")
    from atlas_visibility import allowance, bound, upper_fpr

    with pytest.raises(ValueError, match="Insufficient"):
        allowance(380, .01)
    assert allowance(381, .01) == 0
    # Two candidates consume the same benign sessions. A naive sum would double count.
    groups = {"a": {1, 2}, "b": {1, 2}, "c": {3, 4, 5, 6, 7}, "d": set()}
    normal = Counter(a=7, b=6, c=5, background=1982)
    attacks = Counter(a=11, b=6, c=40, d=3)
    sessions = Counter({k: len(v) for k, v in groups.items()})
    result = bound(normal, sessions, attacks, 1000)
    budget = result["normal_request_budget"]
    assert upper_fpr(budget, 2000) <= .01 < upper_fpr(budget + 1, 2000)
    assert result["attacks_individually_over_budget"] == 40
    best = 0
    for n in range(len(groups) + 1):
        for choice in combinations(groups, n):
            requests = sum(normal[k] for k in choice)
            affected = set().union(*(groups[k] for k in choice))
            if upper_fpr(requests, 2000) <= .01 and upper_fpr(len(affected), 1000) <= .01:
                best = max(best, sum(attacks[k] for k in choice))
    assert best <= result["optimistic_max_detections"] <= sum(attacks.values()) - 40
    assert best == 14
    assert result["optimistic_max_detections"] == 18  # 3 + 11 + 4/6 of the six remaining hits


def test_logatlas_report_reconciles_request_and_session_counts():
    import json
    from pathlib import Path
    report = json.loads(Path("ml/atlas-visibility.json").read_text())
    previous = json.loads(Path("ml/paired-results.json").read_text())["logatlas"]
    assert report["alert_eligible"] is False and len(report["inputs"]) == 4
    assert report["normal_requests"] == previous["requests"]
    assert report["counts"]["normal_http_sessions"] == previous["sessions"]
    assert report["paired"]["flagged_normal_sessions"] == previous["flagged_sessions"]
    assert report["paired"]["flagged_normal_requests"] == previous["flagged_requests"]
    bound = report["bounds"]
    assert (bound["attack_requests_without_normal_match"] +
            bound["attack_requests_with_normal_match"] == report["attack_requests"])
    assert report["paired"]["request_recall"] == report["paired"]["detected_attack_requests"] / report["attack_requests"]
