"""Wait briefly for PostgreSQL before running API migrations on cold start."""

import time

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError

from .db import DATABASE_URL


def wait_for_database(engine, timeout=45):
    deadline = time.monotonic() + timeout
    while True:
        try:
            with engine.connect() as connection:
                connection.execute(text("SELECT 1"))
            return
        except OperationalError:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise RuntimeError("PostgreSQL is unavailable. Check database readiness and credentials.") from None
            time.sleep(min(1, remaining))


def main():
    if not DATABASE_URL.startswith(("postgresql:", "postgresql+")):
        return
    engine = create_engine(DATABASE_URL, connect_args={"connect_timeout": 2})
    try:
        wait_for_database(engine)
    except RuntimeError as error:
        raise SystemExit(str(error)) from None
    finally:
        engine.dispose()


if __name__ == "__main__":
    main()
