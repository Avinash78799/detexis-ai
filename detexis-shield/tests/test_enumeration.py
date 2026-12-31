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
    key = f"dxs:window:{{{site}}}:{'a' * 64}:missing-v2:{int(stamp.timestamp()) // 60}"
    assert isolated_redis.zcard(key) == 40
    assert 0 < isolated_redis.ttl(key) <= 120


def test_reordered_burst_does_not_invent_recon_before_exploit(isolated_redis):
    from app.worker import utc

    site, _ = make_site("ordering.test")
    start = datetime.now(timezone.utc).replace(second=0, microsecond=0)

    def route(index, second):
        name = chr(97 + index // 26) + chr(97 + index % 26)
        return seed(site, "/catalog/" + name, status=404, received_at=start + timedelta(seconds=second))

    # The last distinct route first appeared after the exploit. A delayed batch
    # may still complete the alert, even when it contains older timestamps.
    later = [route(i, 45) for i in range(39)]
    process_batch(site, later, isolated_redis)
    exploit = seed(site, "/search", query_redacted="q=union+select+password",
                   received_at=start + timedelta(seconds=30))
    process_batch(site, [route(39, 5), exploit, route(0, 3)], isolated_redis)
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert {"path_enumeration", "sqli_union"} <= set(incident.rules)
        assert utc(incident.first_recon_at) == start + timedelta(seconds=45)
        assert utc(incident.last_seen) == start + timedelta(seconds=45)
        assert "recon_to_exploit" not in incident.correlations

    # Forty distinct earlier routes now genuinely establish a preceding burst.
    process_batch(site, [route(i, 20) for i in range(40, 80)], isolated_redis)
    with SessionLocal() as db:
        incident = db.scalars(select(Incident).where(Incident.site_id == site)).one()
        assert utc(incident.first_recon_at) == start + timedelta(seconds=20)
        assert "recon_to_exploit" in incident.correlations
        assert db.scalars(select(Alert).where(Alert.site_id == site)).one()
