"""Encrypted daily snapshots for Shield's single Railway replica."""
import hashlib
import os
import re
import subprocess
import tempfile
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit

LIMIT = 240 * 1024 * 1024


def storage(endpoint, region, access, secret):
    import boto3
    from botocore.config import Config
    if not re.fullmatch(r"https://[a-z0-9-]+\.storageapi\.dev", endpoint):
        raise ValueError("Unexpected bucket endpoint")
    return boto3.client("s3", endpoint_url=endpoint, region_name=region,
                        aws_access_key_id=access, aws_secret_access_key=secret,
                        config=Config(connect_timeout=8, read_timeout=60,
                                      retries={"max_attempts": 2},
                                      request_checksum_calculation="when_required",
                                      s3={"addressing_style": "virtual"}))


def prefix(recipient):
    return "shield/daily/" + hashlib.sha256(recipient.encode()).hexdigest()[:24] + "/"


def snapshots(client, bucket, recipient):
    folder = prefix(recipient)
    result = client.list_objects_v2(Bucket=bucket, Prefix=folder, MaxKeys=1000)
    if result.get("IsTruncated"):
        raise RuntimeError("Unexpected backup count")
    keys = {obj["Key"] for obj in result.get("Contents", [])}
    return sorted((item for item in result.get("Contents", [])
                   if re.fullmatch(re.escape(folder) + r"\d{8}-[a-f0-9]{64}\.dump\.age", item["Key"])
                   and item["Key"] + ".ok" in keys
                   and 0 < item["Size"] <= LIMIT), key=lambda item: item["LastModified"])


def write_dump(target, recipient):
    import pyrage
    db = urlsplit(os.environ["DATABASE_URL"])
    if db.hostname != "shield-db.railway.internal" or db.path != "/detexis":
        raise ValueError("Unexpected backup source")
    env = {"PATH": os.environ["PATH"], "PGPASSWORD": db.password, "PGCONNECT_TIMEOUT": "10",
           "PGOPTIONS": "-c statement_timeout=180000"}
    cmd = ["pg_dump", "-h", db.hostname, "-U", "detexis", "-d", "detexis", "-Fc", "--no-password",
           "--lock-wait-timeout=10s", "--exclude-table-data=public.browser_sessions"]
    # Only the encrypted stream reaches the temporary filesystem.
    with subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=env) as proc:
        try:
            pyrage.encrypt_io(proc.stdout, target, [pyrage.x25519.Recipient.from_str(recipient)])
            if proc.wait(timeout=10):
                raise RuntimeError("Database export failed")
        finally:
            if proc.poll() is None:
                proc.kill()


def read_verified(client, bucket, key, output):
    obj = client.get_object(Bucket=bucket, Key=key)
    digest = hashlib.sha256()
    total = 0
    try:
        while chunk := obj["Body"].read(1024 * 256):
            total += len(chunk)
            if total > LIMIT:
                raise ValueError("Archive too large")
            digest.update(chunk)
            if output is not None:
                output.write(chunk)
    finally:
        obj["Body"].close()
    if not total or total != obj["ContentLength"] or not key.endswith("-" + digest.hexdigest() + ".dump.age"):
        raise ValueError("Cloud archive verification failed")
    return total


def snapshot(client, bucket, recipient, now, writer=write_dump):
    items = snapshots(client, bucket, recipient)
    if items and items[-1]["LastModified"] > now + timedelta(minutes=5):
        raise ValueError("Check backup clock")
    if items and items[-1]["LastModified"].date() == now.date():
        return {"created": False}
    with tempfile.TemporaryFile() as encrypted:
        writer(encrypted, recipient)
        size = encrypted.tell()
        if not 0 < size <= LIMIT:
            raise ValueError("Unexpected archive size")
        encrypted.seek(0)
        digest = hashlib.file_digest(encrypted, "sha256").hexdigest()
        key = prefix(recipient) + now.strftime("%Y%m%d-") + digest + ".dump.age"
        encrypted.seek(0)
        client.put_object(Bucket=bucket, Key=key, Body=encrypted, ContentLength=size)
    if read_verified(client, bucket, key, None) != size:
        raise ValueError("Archive size mismatch")
    client.put_object(Bucket=bucket, Key=key + ".ok", Body=b"verified")
    # Never rotate manual copies or another recipient's backups.
    for item in items:
        if item["LastModified"] <= now - timedelta(days=7):
            client.delete_object(Bucket=bucket, Key=item["Key"])
            client.delete_object(Bucket=bucket, Key=item["Key"] + ".ok")
    return {"created": True, "verified_bytes": size}


if __name__ == "__main__":
    client = storage(*(os.environ["SHIELD_BACKUP_" + key] for key in
                       ("ENDPOINT", "REGION", "ACCESS_KEY_ID", "SECRET_ACCESS_KEY")))
    print(snapshot(client, os.environ["SHIELD_BACKUP_BUCKET"], os.environ["SHIELD_BACKUP_RECIPIENT"],
                   datetime.now(timezone.utc)), flush=True)
