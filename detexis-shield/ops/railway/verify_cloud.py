"""Read private recovery inputs from stdin only. Never touch the live database."""
import json
import sys
import tempfile
from pathlib import Path

import pyrage
import backup

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))
from verify_backup import verify_backup


def main():
    config = json.load(sys.stdin)
    identity = pyrage.x25519.Identity.from_str(config["identity"])
    c = config["credentials"]
    client = backup.storage(c["endpoint"], c["region"], c["accessKeyId"], c["secretAccessKey"])
    bucket = c["bucketName"]
    latest = backup.snapshots(client, bucket, str(identity.to_public()))[-1]
    with tempfile.TemporaryDirectory(dir=Path.home() / ".detexis-shield" / "railway") as folder:
        path = Path(folder) / "verified.dump"
        with tempfile.TemporaryFile() as cipher:
            size = backup.read_verified(client, bucket, latest["Key"], cipher)
            cipher.seek(0)
            with path.open("xb") as plain:
                pyrage.decrypt_io(cipher, plain, [identity])
        result = verify_backup(path, expected_revision=config.get("expected_revision", "0014"))
        result.pop("sha256")
        print(json.dumps(dict(result, encrypted_bytes=size, created=latest["LastModified"].isoformat())))


if __name__ == "__main__":
    main()
