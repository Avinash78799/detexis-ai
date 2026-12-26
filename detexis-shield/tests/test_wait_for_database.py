from unittest.mock import MagicMock

import pytest
from sqlalchemy.exc import OperationalError

from app import wait_for_database as startup


def test_wait_retries_before_the_first_success(monkeypatch):
    engine = MagicMock()
    connection = MagicMock()
    engine.connect.side_effect = [OperationalError(None, None, Exception("fixture")), connection]
    monkeypatch.setattr(startup.time, "sleep", lambda seconds: None)

    startup.wait_for_database(engine)

    assert engine.connect.call_count == 2
    statement = connection.__enter__.return_value.execute.call_args.args[0]
    assert str(statement) == "SELECT 1"


def test_wait_stops_at_the_deadline_without_exposing_connection_errors(monkeypatch):
    engine = MagicMock()
    engine.connect.side_effect = OperationalError(None, None, Exception("private-diagnostic"))
    ticks = iter([0, 1, 4])
    monkeypatch.setattr(startup.time, "monotonic", lambda: next(ticks))
    sleeps = []
    monkeypatch.setattr(startup.time, "sleep", sleeps.append)

    with pytest.raises(RuntimeError, match="^PostgreSQL is unavailable") as error:
        startup.wait_for_database(engine, timeout=3)

    assert "private-diagnostic" not in str(error.value)
    assert engine.connect.call_count == 2
    assert sleeps == [1]
