from datetime import datetime, timezone, timedelta

from sqlalchemy import select

from app.db import SessionLocal
from app.models import Alert, Incident
from app.rules import missing_path
from app.worker import process_batch
from test_pipeline import seed
from test_smoke import make_site


def test_ignore_bundle_and_normalize_dynamic_routes():
    assert missing_path("GET", 404, "/products/987") == missing_path("GET", 404, "/products/456/")
    assert missing_path("GET", 404, "/bundle.JS") is None
    assert missing_path("POST", 404, "/example") is None
    assert missing_path("GET", 200, "/example") is None


def test_missing_paths_are_isolated_bounded_and_deduplicated(isolated_redis):
    site, _ = make_site("enumeration.test")
    other, _ = make_site("other-enumeration.test")
    stamp = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    def add(i, target=site, when=stamp, **extra):
        path = "/catalog/" + chr(97 + i // 26) + chr(97 + i % 26)
        return seed(target, path, status=404, received_at=when, **extra)

    first = [add(i) for i in range(39)]
    first += [add(0), add(39, ip_hash="b" * 64), add(39, when=stamp + timedelta(minutes=1))]
    assert process_batch(site, first, isolated_redis) == len(first)
    process_batch(other, [add(39, target=other)], isolated_redis)
    with SessionLocal() as db:
        assert not db.scalars(select(Incident).where(Incident.site_id.in_([site, other]))).all()
    more = [add(i) for i in range(39, 45)]
    assert process_batch(site, more, isolated_redis) == 6
    assert process_batch(site, more, isolated_redis) == 0
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert incident.rules == ["path_enumeration"]
        assert db.scalars(select(Alert).where(Alert.site_id == site)).one().incident_id == incident.id
    key = f"dxs:window:{{{site}}}:{'a' * 64}:missing:{int(stamp.timestamp()) // 60}"
    assert isolated_redis.scard(key) == 40
    assert 0 < isolated_redis.ttl(key) <= 120
