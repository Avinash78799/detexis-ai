from datetime import datetime, timezone

import pytest


@pytest.mark.parametrize("day,usage,expected", [
    (1, .01, "insufficient history"), (3, .1, "within budget"),
    (3, .34, "limited headroom"), (3, .5, "over budget"),
    (3, -1, None), (3, float("nan"), None), (10, .5, None)
])
def test_budget(monkeypatch, day, usage, expected):
    monkeypatch.syspath_prepend("ops/railway")
    from free_budget import forecast
    report = {"billingPeriod": {"start": "2026-12-01T00:00:00Z", "end": "2026-12-08T00:00:00Z"},
              "currentUsageDollars": usage}
    now = datetime(2026, 12, day, 12, tzinfo=timezone.utc)
    if expected is None:
        with pytest.raises(ValueError):
            forecast(report, now)
    else:
        assert forecast(report, now)["status"] == expected
