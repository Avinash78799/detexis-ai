"""Recoverable processing: the database is the source of pending events."""
from datetime import datetime, timedelta, timezone
from hashlib import blake2b
from statistics import mean, pstdev
from uuid import uuid4

from redis.exceptions import WatchError
from rq import Queue
from rq.exceptions import DeserializationError
from sqlalchemy import select, literal, bindparam, tuple_

from detexis_shield.features import extract_features
from . import advisory
from .db import SessionLocal
from .models import Alert, Event, HourBucket, Incident, Site, IncidentAction
from .redis_store import get_redis
from .rules import login_route, MISSING_PATH_LIMIT, evaluate, missing_path, submission_route
from .rule_manifest import RULESET_RELEASE, RULES_SHA256
from .login_risk import login_findings

WINDOW = """
redis.call('ZADD', KEYS[1], 'NX', ARGV[1], ARGV[2])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', ARGV[1] - 60)
redis.call('EXPIRE', KEYS[1], 120)
return redis.call('ZCOUNT', KEYS[1], ARGV[1] - 60, ARGV[1])
"""
# Keep the first observation of each of the earliest distinct routes. A delayed
# event may complete a burst, but cannot move its evidence ahead of route 40.
MISSING_WINDOW = """
local limit = tonumber(ARGV[2])
redis.call('ZADD', KEYS[1], 'LT', ARGV[3], ARGV[1])
redis.call('ZREMRANGEBYRANK', KEYS[1], limit, -1)
redis.call('EXPIRE', KEYS[1], 120)
local last = redis.call('ZRANGE', KEYS[1], limit - 1, limit - 1, 'WITHSCORES')
return {redis.call('ZCARD', KEYS[1]), last[2] or '0'}
"""
SEVERITY = {"low": 0, "medium": 1, "high": 2, "critical": 3}
RECON_RULES = {"path_enumeration", "sensitive_path", "scanner_ua", "honeytoken"}
EXPLOIT_RULES = {"form_execution_signal", "code_execution_probe", "sqli_boolean", "sqli_union", "sqli_time",
                 "xss", "command_injection", "forwarded_execution", "forwarded_private_url", "cookie_execution", "cookie_private_url",
                 "ssrf_params", "form_private_url"}
EVENT_QUEUE_HIGH_WATER = 256
EVENT_JOB = "app.worker.process_batch"


def utc(value):
    return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)


def enqueue_batch(site_id, event_ids, redis=None):
    """Publish an event batch if there is room; committed rows remain recoverable."""
    redis = redis if redis is not None else get_redis()
    queue = Queue("shield", connection=redis)
    return enqueue_if_room(queue, EVENT_JOB, args=(site_id, event_ids),
                           timeout=120, result_ttl=0, failure_ttl=86400)


def enqueue_if_room(queue, function, **options):
    """Apply the same Redis waiting-job limit to every Shield queue publisher."""
    for _ in range(3):
        try:
            with queue.connection.pipeline() as pipe:
                pipe.watch(queue.key)
                if pipe.llen(queue.key) >= EVENT_QUEUE_HIGH_WATER:
                    return None
                job = queue.enqueue_call(function, pipeline=pipe, **options)
                pipe.execute()
                return job
        except WatchError:
            # A concurrent enqueue or dequeue changed the count we observed.
            continue
    return None


def baseline_history(db, site, hour):
    # Compare the same UTC hour on the previous seven days.
    expected = [hour - timedelta(days=day) for day in range(1, 8)]
    samples = list(db.scalars(select(HourBucket.count).where(
        HourBucket.site_id == site.id, HourBucket.hour.in_(expected))))
    return samples, len(samples) == len(expected) and utc(site.created_at) <= expected[-1]


def baseline_threshold(db, site, hour):
    if utc(site.created_at) > hour - timedelta(days=7):
        return None
    samples, ready = baseline_history(db, site, hour)
    if not ready:
        return None  # Missing telemetry is not evidence of zero normal traffic.
    return max(100, mean(samples) + 3 * pstdev(samples))


def save_event_results(db, updates):
    if not updates:
        return
    events = Event.__table__
    site = bindparam("batch_site_id", type_=events.c.site_id.type)
    if db.bind.dialect.name == "postgresql":
        site = select(site).offset(0).scalar_subquery()
    statement = events.update().where(events.c.site_id == site,
        events.c.event_id == bindparam("batch_event_id")).values(
            features=bindparam("result_features"), findings=bindparam("result_findings"),
            processed_at=bindparam("result_processed_at"))
    # Keep event writes in the same transaction as incident and baseline changes.
    # A core executemany avoids ORM literal-site UPDATEs picking a broad index
    # for every event in a newly growing tenant (see PROCESSING-LATENCY.md).
    db.execute(statement, updates)


def process_batch(site_id, event_ids, redis=None):
    redis = redis if redis is not None else get_redis()
    with SessionLocal() as db:
        # FOR NO KEY UPDATE serializes workers without blocking the KEY SHARE
        # lock taken by new event inserts' site foreign-key checks. The worker
        # never changes the site's key. SQLAlchemy calls this key_share=True.
        site = db.scalar(select(Site).where(Site.id == site_id).with_for_update(key_share=True))
        if site is None:
            return 0
        # New sites can grow faster than PostgreSQL's column statistics refresh.
        # A scalar init-plan uses average site selectivity instead of a stale
        # "one row" estimate that scanned the site's whole history for each job.
        identity = (select(literal(site_id)).offset(0).scalar_subquery()
                    if db.bind.dialect.name == "postgresql" else site_id)
        rows = db.scalars(select(Event).where(Event.site_id == identity, Event.event_id.in_(event_ids),
                                              Event.processed_at.is_(None)).order_by(Event.received_at)).all()
        # Pipeline Redis round trips while retaining event order and atomic Lua windows.
        pipeline = redis.pipeline(transaction=False)
        window_types = []
        for event in rows:
            stamp = utc(event.received_at)
            key = f"dxs:window:{{{site_id}}}:{event.ip_hash}"
            pipeline.eval(WINDOW, 1, key, stamp.timestamp(), event.event_id)
            login = event.status in {401, 403} and login_route(event.path)
            route = missing_path(event.method, event.status, event.path)
            submission = submission_route(event.method, event.path)
            window_types.append((login, route is not None, submission))
            if submission:
                pipeline.eval(WINDOW, 1, key + ":post:" + submission, stamp.timestamp(), event.event_id)
            if route is not None:
                minute = int(stamp.timestamp()) // 60
                digest = blake2b(route.encode(), digest_size=16).hexdigest()
                pipeline.eval(MISSING_WINDOW, 1, f"{key}:missing-v2:{minute}", digest,
                              MISSING_PATH_LIMIT, stamp.timestamp())
            if login:
                pipeline.eval(WINDOW, 1, key + ":login", stamp.timestamp(), event.event_id)
        counts = iter(pipeline.execute())
        # Fetch at most this batch's groups once; the Site lock still serializes
        # incident/outbox decisions with other workers and owner triage.
        groups = {(row.ip_hash, int(utc(row.received_at).timestamp()) // 300) for row in rows}
        existing = db.scalars(select(Incident).where(Incident.site_id == site_id,
            tuple_(Incident.ip_hash, Incident.bucket).in_(groups))).all() if groups else []
        incidents = {(incident.ip_hash, incident.bucket): incident for incident in existing}
        existing_ids = [incident.id for incident in existing]
        alerted = set(db.scalars(select(Alert.incident_id).where(Alert.site_id == site_id,
            Alert.incident_id.in_(existing_ids))).all()) if existing_ids else set()
        pending_alerts = set()
        buckets, thresholds = {}, {}
        updates = []
        for event, (login, missing, submission) in zip(rows, window_types):
            stamp = utc(event.received_at)
            count = next(counts)
            submissions = next(counts) if submission else 0
            missing_count, burst_time = next(counts) if missing else (0, 0)
            failed = next(counts) if login else 0
            settings = site.settings or {}
            notes = []
            hits = [f.json() for f in evaluate(event.path, event.query_redacted, event.ua, event.status, notes=notes,
                analytics_only=settings.get("analytics_only"),
                form_signal="form_execution_syntax" in (event.flags or []),
                form_private="form_private_destination" in (event.flags or []),
                forwarded_flags=event.flags or (),
                method=event.method, submissions=submissions, honeytokens=site.honeytokens,
                request_count=count, failed_logins=failed, missing_count=missing_count,
                login_threshold=max(3, int(settings.get("login_threshold", 10))),
                flood_threshold=max(20, int(settings.get("flood_threshold", 300))))]
            hits.extend(login_findings(event.flags, event.status))
            features = extract_features(event.path, event.query_redacted)  # Never trust client features.
            features.update(rules_release=RULESET_RELEASE, rules_source_sha256=RULES_SHA256)
            if notes:
                features["private_analytics_url"] = True
            hour = stamp.replace(minute=0, second=0, microsecond=0)
            if hour not in buckets:
                # Persist a prior hour before using it as baseline history.
                if buckets:
                    db.flush()
                bucket = db.get(HourBucket, (site_id, hour))
                if bucket is None:
                    bucket = HourBucket(site_id=site_id, hour=hour, count=0)
                    db.add(bucket)
                buckets[hour] = bucket
                thresholds[hour] = baseline_threshold(db, site, hour)
            bucket = buckets[hour]
            bucket.count += 1
            threshold = thresholds[hour]
            if threshold is not None and bucket.count > threshold:
                hits.append({"rule_id": "volume_anomaly", "severity": "medium", "cwe": "CWE-400",
                             "owasp": "A06:2025", "reason": "Current hour exceeds the seven-day same-hour mean + 3σ"})
            # Advisory predictions are never passed to the incident or alert pipeline.
            observation = advisory.predict(event.path, event.query_redacted)
            if observation is not None:
                features["advisory"] = observation
            # ML failures fall back to the existing rule findings.
            from .ml_runtime import classify
            prediction = classify(features, path_value=event.path, query=event.query_redacted)
            if prediction is not None:
                features = {**features, "ml": prediction}
                if prediction["alert"]:
                    hits.append({"rule_id": "ml_request", "severity": "medium", "cwe": "CWE-20",
                                 "owasp": "A05:2025", "reason": "Classifier score exceeded the validated threshold"})
            if hits:
                group = int(stamp.timestamp()) // 300
                group_key = (event.ip_hash, group)
                incident = incidents.get(group_key)
                severity = max((h["severity"] for h in hits), key=SEVERITY.get)
                if incident is None:
                    incident = Incident(id=str(uuid4()), site_id=site_id, ip_hash=event.ip_hash, bucket=group,
                                        severity=severity, rules=[], correlations=[], event_count=0,
                                        first_seen=stamp, last_seen=stamp)
                    db.add(incident)
                    incidents[group_key] = incident
                incident.severity = max(incident.severity, severity, key=SEVERITY.get)
                if incident.status == "resolved":
                    incident.status = "open"
                    db.add(IncidentAction(incident_id=incident.id, previous_status="resolved", status="open",
                                          note="Reopened automatically when another matching event was processed"))
                existing = set(incident.rules)
                current = {h["rule_id"] for h in hits}
                correlations = set(incident.correlations)
                # Earliest recon and latest exploit are enough to prove that
                # some recon strictly preceded an exploit within this group.
                first_recon, last_exploit = incident.first_recon_at, incident.last_exploit_at
                evidence_end = stamp
                recon = current & RECON_RULES
                if recon:
                    evidence_at = stamp
                    if "path_enumeration" in recon:
                        burst_at = datetime.fromtimestamp(float(burst_time), timezone.utc)
                        evidence_end = max(stamp, burst_at)
                        evidence_at = burst_at if len(recon) == 1 else min(stamp, burst_at)
                    if first_recon is None or evidence_at < utc(first_recon):
                        incident.first_recon_at = first_recon = evidence_at
                if current & EXPLOIT_RULES and (last_exploit is None or stamp > utc(last_exploit)):
                    last_exploit = incident.last_exploit_at = stamp
                if first_recon is not None and last_exploit is not None and utc(first_recon) < utc(last_exploit):
                    correlations.add("recon_to_exploit")
                if "login_brute_force" in current:
                    correlations.add("repeated_login_failures")  # Credentials are not collected; stuffing is not proven.
                if "request_flood" in current:
                    correlations.add("flood")
                incident.rules = sorted(existing | current)
                incident.correlations = sorted(correlations)
                incident.first_seen = min(utc(incident.first_seen), stamp)
                incident.last_seen = max(utc(incident.last_seen), evidence_end)
                incident.event_count += 1
                # Validated model alerts and enumeration bursts also notify at medium severity.
                notify = SEVERITY[incident.severity] >= 2 or bool({"auth_post_burst", "path_enumeration", "ml_request"} & current)
                if notify and incident.id not in alerted:
                    pending_alerts.add(incident.id)
                    alerted.add(incident.id)
            updates.append({"batch_site_id": site_id, "batch_event_id": event.event_id,
                            "result_features": features, "result_findings": hits,
                            "result_processed_at": datetime.now(timezone.utc)})
        save_event_results(db, updates)
        if pending_alerts:
            # Insert all new incident parents before their outbox foreign keys.
            # Flush is not commit: a failure still rolls back the entire batch.
            db.flush()
            db.add_all([Alert(site_id=site_id, incident_id=identity) for identity in pending_alerts])
        db.commit()
        return len(rows)


def published_events(queue):
    # A job can move from the queue to the intermediate list and then to the
    # started registry during this read. Snapshot in that order. Duplicate
    # jobs remain safe if workers complete or another publisher races us.
    job_ids = set(queue.get_job_ids())
    job_ids.update(queue.intermediate_queue.get_job_ids())
    started = queue.started_job_registry
    job_ids.update(set(started.get_job_ids(cleanup=False)) - set(started.get_expired_job_ids()))
    reserved = set()
    for job in queue.job_class.fetch_many(job_ids, connection=queue.connection, serializer=queue.serializer):
        try:
            if job is not None and job.func_name == EVENT_JOB:
                site_id, event_ids = job.args
                reserved.update((site_id, event_id) for event_id in event_ids)
        except (DeserializationError, TypeError, ValueError):
            continue  # A corrupt job cannot reserve database rows from recovery.
    return reserved


def recover_pending(limit=1000, redis=None, *, received_before=None):
    redis = redis if redis is not None else get_redis()
    queue = Queue("shield", connection=redis)
    if queue.count >= EVENT_QUEUE_HIGH_WATER:
        return 0
    query = select(Event.site_id, Event.event_id).where(Event.processed_at.is_(None))
    if received_before is not None:
        query = query.where(Event.received_at < received_before)
    with SessionLocal() as db:
        rows = db.execute(query.order_by(Event.received_at).limit(limit)).all()
    if not rows:
        return 0
    reserved = published_events(queue)
    groups = {}
    for site_id, event_id in rows:
        if (site_id, event_id) not in reserved:
            groups.setdefault(site_id, []).append(event_id)
    published = 0
    for site_id, ids in groups.items():
        for start in range(0, len(ids), 100):
            batch = ids[start:start + 100]
            if enqueue_batch(site_id, batch, redis) is None:
                return published
            published += len(batch)
    return published
