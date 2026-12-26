import json


def test_only_unambiguous_requests_and_distinct_login_groups_count(monkeypatch):
    monkeypatch.syspath_prepend("ml")
    from srbh_replay import evaluate

    def row(cookie, normal, attack):
        fields = [""] * 24 + [str(normal), str(attack)] + ["0"] * 12
        fields[6], fields[12] = "/fixture", cookie
        return fields

    class Fixture:
        threshold = .5

        def scores(self, inputs):
            assert len(inputs) == 4 and all(len(v) == 74 for v in inputs)
            return [.9, .2, .7, .8]

    marker = "wordpress_logged_in_example=private-fixture"
    result = evaluate(iter([
        [""] * 24 + ["000 - Normal"],
        row(marker, 1, 0), row(marker, 1, 0), row(marker, 0, 1),
        row("wordpress_test_cookie=other", 1, 0),
        row(marker, 0, 0), row(marker, 1, 1), ["bad row"],
    ]), Fixture())
    assert result["rows"]["normal"] == 3
    assert result["rows"]["grouped_normal"] == 2
    assert result["groups_with_normal"] == result["flagged_normal_groups"] == 1
    assert result["groups_with_attack"] == result["distinct_login_groups"] == 1
    assert result["rows"]["ambiguous"] == 2 and result["rows"]["invalid"] == 1
    assert result["recall"] == 1 and result["alert_eligible"] is False
    assert "private-fixture" not in json.dumps(result)
