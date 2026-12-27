import io
from datetime import datetime, timedelta, timezone

import pytest


class Bucket:
    def __init__(self):
        self.objects = {}
        self.now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        self.corrupt = False

    def list_objects_v2(self, Bucket, Prefix, MaxKeys):
        return {"Contents": [{"Key": k, "Size": len(data), "LastModified": stamp}
                             for k, (stamp, data) in self.objects.items() if k.startswith(Prefix)]}

    def put_object(self, Bucket, Key, Body, **kwargs):
        self.objects[Key] = self.now, Body if isinstance(Body, bytes) else Body.read()

    def get_object(self, Bucket, Key):
        data = self.objects[Key][1]
        return {"Body": io.BytesIO(b"!" * len(data) if self.corrupt else data), "ContentLength": len(data)}

    def delete_object(self, Bucket, Key):
        del self.objects[Key]


def test_cloud_rotation_requires_verified_readback(monkeypatch):
    monkeypatch.syspath_prepend("ops/railway")
    import backup
    client = Bucket()

    def run(recipient="alice"):
        return backup.snapshot(client, "private", recipient, client.now,
                               lambda file, key: file.write(b"test archive"))

    run("bob")
    keep = set(client.objects)
    assert run()["created"]
    old = set(client.objects) - keep
    assert len(old) == 2
    assert not run()["created"]
    client.now += timedelta(days=7)
    client.corrupt = True
    with pytest.raises(ValueError, match="verification failed"):
        run()
    assert old <= client.objects.keys()
    assert len(backup.snapshots(client, "private", "alice")) == 1
    client.corrupt = False
    assert run()["created"]
    assert old.isdisjoint(client.objects)
    assert keep <= client.objects.keys()
    client.now -= timedelta(hours=1)
    with pytest.raises(ValueError, match="clock"):
        run()
