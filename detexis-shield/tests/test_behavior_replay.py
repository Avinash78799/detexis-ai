import math

import pytest


@pytest.fixture
def behavior(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    import behavior_replay
    return behavior_replay


def row(*lines, attack=False, host="site"):
    return {"data_type": "individual_attack" if attack else "session",
            "is_attack": attack, "label": int(attack), "logs": lines,
            "metadata": '{"host":"' + host + '"}'}


def line(stamp, path="item", status=404, client="synthetic"):
    return f'{client} - - [{stamp}] "GET /{path} HTTP/1.1" {status} 0'


def test_utc_splits_drop_crossing_sessions_and_preserve_denominators(behavior):
    first = line("27/Jan/2022:00:20:00 +0100")
    second = line("27/Jan/2022:00:00:00 +0000")
    third = line("03/Feb/2022:00:00:00 +0000")
    clean = line("03/Feb/2022:00:00:01 +0000", status=200)
    parts, excluded = behavior.atlas([row(first), row(first, second), row(second),
                                     row(third, attack=True), row(third, clean)])
    assert excluded == {"cross_boundary_rows": 1, "cross_boundary_requests": 2}
    assert parts["fit"].counts == parts["calibration"].counts == {0: 1}
    assert parts["later"].sessions == 1
    assert parts["later"].counts == {1: 1, 0: 2}
    with pytest.raises(ValueError, match="labels"):
        behavior.atlas([dict(row(first), label=1)])


def test_feature_prefix_is_independent_of_labels_and_future_requests(behavior):
    def features(items):
        window = behavior.Window()
        for item in items:
            window.append(*item)
        return list(behavior.observations(window))

    prefix = [(100, "a", 1, None), (100, "a", 0, 0), (101, "b", 1, None)]
    later = [(102, "c", 1, None)]
    before = features(prefix)
    assert features(later + prefix)[:3] == before
    assert before[1][0][2] == .5
    assert before[2][0][3] == math.log1p(1)
    flipped = [(s, path, 1-y, None) for s, path, y, _ in prefix]
    assert [x[:2] for x in before] == [x[:2] for x in features(flipped)]


def test_minute_source_and_host_isolation_and_rule_comparison(behavior):
    stamp = "03/Feb/2022:00:00:02 +0000"
    rows = [row(line(stamp, chr(65 + i // 26) + chr(65 + i % 26)), attack=True)
            for i in range(41)]
    rows += [row(line(stamp, "other"), line(stamp, "more"), host="other"),
             row(line(stamp, client="other")), row(line("03/Feb/2022:00:01:01 +0000")),
             row(line(stamp, "broken.js"))]
    sample = behavior.atlas(rows)[0]["later"]
    assert len(sample.windows) == 4
    result = behavior.evaluate(sample, lambda x: float(x[1] > math.log1p(1)), .5)
    assert result["normal"]["eligible"] == 4
    assert result["normal"]["model"] == {"flagged": 1, "minutes": 1, "sessions": 1}
    assert result["attack"]["rule"]["flagged"] == 2
    assert result["attack"]["model_only"]["flagged"] == 38
    assert result["attack"]["model"]["minutes"] == 1
    assert result["attack"]["additional_minutes"] == 0
    assert result["normal"]["additional_minutes"] == 1
    assert result["normal_sessions"] == 4


def test_cutoff_excludes_ties_and_requires_normal_404s(behavior):
    sample = behavior.Sample()
    sample.add("owner", 102, "/page", 1)
    with pytest.raises(ValueError, match="normal calibration"):
        behavior.calibration_threshold(sample, lambda x: .7)
    sample.add("owner", 104, "/other", 0)
    threshold = behavior.calibration_threshold(sample, lambda x: .7)
    assert threshold == .7
    result = behavior.evaluate(sample, lambda x: .7, threshold)
    assert result["normal"]["model"]["flagged"] == 0
    assert result["normal_sessions"] is None


def test_external_source_overlap_is_removed_even_when_discovered_late(behavior):
    from hashlib import sha256

    def request(source, bucket, status="404"):
        agent = next(str(i) for i in range(10000)
                     if sha256((source + "\x00" + str(i)).encode()).digest()[0] % 32 == bucket)
        return [source, "2024-12-01T09:03:04+00:00", "GET", "/page", "HTTP/1.1",
                status, "", "", agent, "", "", "0", ""]

    header = ["ip", "time", "method", "url", "protocol", "status"]
    data = [header, request("shared", 3), request("only", 3),
            request("shared", 2), request("other", 9), request("other", 1),
            request("only", 4, "200"), ["incomplete"]]
    pilot, test, excluded = behavior.split_external(iter(data))
    assert pilot.counts[0] == 1 and test.counts[0] == 2
    assert len(test.windows) == 1 and not (pilot.windows.keys() & test.windows.keys())
    assert excluded == {"malformed": 1, "shared_source": 2, "prior_development": 1}


def test_replay_reconciles_populations_and_detector_differences():
    from pathlib import Path
    import json

    report = json.loads(Path("ml/behavior-results.json").read_text())
    reference = json.loads(Path("ml/atlas-visibility.json").read_text())
    assert report["alert_eligible"] is False
    assert report["stricter_threshold"] >= report["threshold"] >= .5
    assert report["excluded"] == {}
    for name, digest in reference["inputs"].items():
        assert report["inputs"][name] == digest
    parts = [report[k] for k in ("fit", "calibration", "later")]
    assert sum(p["normal_sessions"] for p in parts) == reference["counts"]["normal_http_sessions"]
    for label in ("attack", "normal"):
        assert sum(p[label]["requests"] for p in parts) == reference[label + "_requests"]
        for split in ("later", "external_unseen_sources"):
            original = report[split][label]
            stricter = report["stricter"][split][label]
            assert original["rule"] == stricter["rule"]
            assert stricter["requests"] == original["requests"]
            assert stricter["model"]["flagged"] <= original["model"]["flagged"]
            for result in (original, stricter):
                assert result["model"]["flagged"] <= result["eligible"] <= result["requests"]
                assert (result["rule"]["flagged"] + result["model_only"]["flagged"]
                        - result["rule_only"]["flagged"] == result["model"]["flagged"])
                assert (result["rule"]["minutes"] + result["additional_minutes"]
                        - result["missed_rule_minutes"] == result["model"]["minutes"])
    assert report["external_unseen_sources"]["normal_sessions"] is None
