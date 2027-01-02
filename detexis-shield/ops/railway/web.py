"""Single-replica Railway launcher. Keep Redis private to this container."""
import os
import signal
import subprocess
import sys
import time
from threading import Event, Thread
from urllib.parse import urlsplit


def validate(env):
    db = urlsplit(env.get("DATABASE_URL", ""))
    if (db.scheme != "postgresql+psycopg2" or db.hostname != "shield-db.railway.internal"
            or not db.password or db.path != "/detexis"):
        raise RuntimeError("Missing private Railway database")
    mode = env.get("SHIELD_REGISTRATION", "invite")
    if mode not in {"public", "invite"}:
        raise RuntimeError("Unknown registration mode")
    if mode == "invite" and len(env.get("SHIELD_BETA_INVITE_SECRET", "")) < 32:
        raise RuntimeError("Invitation-only registration requires a secret")
    if env.get("SCANNER_SERVICE_URL") != "http://shield-scanner.railway.internal:8001":
        raise RuntimeError("Missing private scanner")
    port = int(env.get("PORT", "8080"))
    if not 1024 <= port <= 65535 or port == 6379:
        raise RuntimeError("Invalid public port")
    return str(port)


def shutdown(children):
    # Stop producers and consumers before their local queue.
    for group in (children[1:], children[:1]):
        for child in group:
            if child.poll() is None:
                child.terminate()
        deadline = time.monotonic() + 8
        for child in group:
            try:
                child.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()


def backup_loop(stop, env):
    while not stop.is_set():
        try:
            check = subprocess.run([sys.executable, "-B", "/srv/backup.py"], timeout=420,
                                   env=env, capture_output=True, text=True, check=True)
            print("Shield cloud backup check:", check.stdout.strip(), flush=True)
            stop.wait(3600)
        except (OSError, subprocess.SubprocessError):
            print("Shield cloud backup failed. Retrying in 15 minutes.", flush=True)
            stop.wait(900)


def run_with_maintenance(server, maintain, ready, *, timeout=90):
    """One API process, one maintenance thread. Never run work on the ASGI loop."""
    stop = Event()
    failed = Event()

    def background():
        try:
            maintain(stop)
        finally:
            if not stop.is_set():
                failed.set()
                server.should_exit = True

    thread = Thread(target=background, name="shield-maintenance", daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + timeout
        while not ready():
            if not thread.is_alive() or time.monotonic() >= deadline:
                raise RuntimeError("Maintenance startup failed")
            stop.wait(.25)
        if not thread.is_alive():
            raise RuntimeError("Maintenance stopped before startup")
        server.run()
        if failed.is_set():
            raise RuntimeError("Maintenance stopped while serving")
    finally:
        stop.set()
        thread.join(timeout=5)


def serve():
    import uvicorn
    from app import maintenance, maintenance_health
    from app.redis_store import get_redis

    connection = get_redis()
    connection.delete(maintenance_health.progress_key())
    config = uvicorn.Config("app.main:app", host="0.0.0.0", port=int(validate(os.environ)),
                            access_log=False, limit_concurrency=24, ws_max_size=4112,
                            ws_per_message_deflate=False)
    run_with_maintenance(uvicorn.Server(config), maintenance.run_forever,
                         lambda: maintenance_health.healthy(connection))


def main():
    validate(os.environ)
    os.environ["SHIELD_HOSTING"] = "railway"
    if os.environ.get("SHIELD_REGISTRATION") == "public":
        os.environ.pop("SHIELD_BETA_INVITE_SECRET", None)
    os.environ["REDIS_URL"] = "redis://127.0.0.1:6379/0"
    backup_env = {k: os.environ.pop(k) for k in list(os.environ) if k.startswith("SHIELD_BACKUP_")}
    backup_env.update(PATH=os.environ["PATH"], DATABASE_URL=os.environ["DATABASE_URL"])
    if "SHIELD_BACKUP_RECIPIENT" in backup_env:
        os.environ["SHIELD_CLOUD_BACKUPS"] = "1"
    stop = Event()
    for signum in (signal.SIGINT, signal.SIGTERM):
        signal.signal(signum, lambda *_: stop.set())
    python = sys.executable
    subprocess.run([python, "-m", "app.wait_for_database"], check=True, timeout=60)
    subprocess.run(["alembic", "upgrade", "head"], check=True, timeout=90)
    children = []
    try:
        children.append(subprocess.Popen([
            "redis-server", "--bind", "127.0.0.1", "--protected-mode", "yes",
            "--maxmemory", "48mb", "--maxmemory-policy", "noeviction",
            "--save", "", "--appendonly", "no", "--dir", "/tmp",
        ], env={"PATH": os.environ["PATH"]}))
        from app.redis_store import get_redis
        from redis.exceptions import RedisError
        for _ in range(50):
            if stop.wait(.2):
                return
            try:
                if get_redis().ping():
                    break
            except RedisError:
                pass
        else:
            raise RuntimeError("Private queue did not start")
        children.append(subprocess.Popen([python, "-m", "app.run_worker"]))
        from app import worker_health
        for _ in range(90):
            if stop.wait(1):
                return
            if any(child.poll() is not None for child in children):
                raise RuntimeError("Shield background startup failed")
            try:
                key = worker_health.REGISTRATION_FILE.read_text().strip()
                if worker_health.healthy(get_redis(), key):
                    break
            except (FileNotFoundError, RedisError):
                pass
        else:
            raise RuntimeError("Background processes did not become ready")
        print("Shield worker ready", flush=True)
        # GET on the POST-only verification route exercises private routing
        # without requesting any external site or submitting a proof.
        import httpx
        try:
            response = httpx.get(os.environ["SCANNER_SERVICE_URL"] + "/verify",
                                 timeout=8, trust_env=False)
            scanner_ok = response.status_code == 405
        except httpx.HTTPError:
            scanner_ok = False
        print("Private scanner reachable" if scanner_ok else "Private scanner unavailable", flush=True)
        children.append(subprocess.Popen([python, __file__, "--serve"]))
        if "SHIELD_BACKUP_RECIPIENT" in backup_env:
            Thread(target=backup_loop, args=(stop, backup_env), daemon=True).start()
        while not stop.wait(1):
            if any(child.poll() is not None for child in children):
                raise RuntimeError("A required Shield process stopped")
    finally:
        stop.set()
        shutdown(children)


if __name__ == "__main__":
    if sys.argv[1:] == ["--serve"]:
        serve()
    else:
        main()
