"""Local replay only. Temporary shards contain keyed digests and coarse request fields."""
from collections import Counter
import csv
from datetime import datetime
from hashlib import blake2b
from io import TextIOWrapper
import json
import os
from pathlib import Path
from struct import Struct
from urllib.parse import unquote
from zipfile import ZipFile

from behavior_replay import file_hash, minute_start, records, REQUEST
from app.rules import ASSET_SUFFIXES

ROW = Struct("<QQIBBBBBi")
SHARDS = 32


def fields(target, method, status):
    path, sep, _ = target.partition("?")
    path = unquote(path[:2048]).lower().rstrip("/")
    return path, int(method == "POST"), int(bool(sep)), int(path.endswith(ASSET_SUFFIXES)), status // 100


class Writer:
    def __init__(self, folder):
        folder.mkdir(exist_ok=False)
        self.folder = folder
        self.secret = os.urandom(32)
        self.streams = {}
        self.counts = Counter()

    def token(self, value):
        return int.from_bytes(blake2b(value.encode(), digest_size=8, key=self.secret).digest(), "little")

    def add(self, part, client, second, target, method, status, label, session=-1):
        source = self.token(client)
        name = f"{part}-{source % SHARDS:02}.bin"
        if name not in self.streams:
            self.streams[name] = (self.folder/name).open("xb")
        path, post, query, asset, code = fields(target, method, status)
        self.streams[name].write(ROW.pack(source, self.token(path), second, post, query, asset,
                                           code, label, session))
        self.counts[part] += 1

    def close(self):
        for stream in self.streams.values():
            stream.close()


def atlas(rows, writer):
    cut1 = minute_start("27/Jan/2022:00:00", "+0000")
    cut2 = minute_start("03/Feb/2022:00:00", "+0000")
    for index, row in enumerate(rows):
        attack = row["data_type"] == "individual_attack"
        if row["data_type"] not in ("session", "individual_attack") or row["is_attack"] is not attack or row["label"] != int(attack):
            raise ValueError("Invalid label")
        batch = []
        host = json.loads(row["metadata"])["host"]
        for line in row["logs"]:
            request = REQUEST.search(line)
            if not request:
                continue
            stamp, offset = line[request.start()+1:line.index("]", request.start())].split()
            second = minute_start(stamp[:-3], offset) + int(stamp[-2:])
            part = "fit" if second < cut1 else "calibration" if second < cut2 else "later"
            method = request[0].split('"',1)[1].partition(" ")[0]
            status = line[request.end():].strip().partition(" ")[0]
            client = host + "\0" + line.partition(" ")[0]
            batch.append((part, client, second, request[1], method, int(status) if status.isdecimal() else 0,
                          int(attack), -1 if attack else index))
        if len({r[0] for r in batch}) == 1:
            for entry in batch:
                writer.add(*entry)


def external(path, writer):
    with ZipFile(path) as z:
        with TextIOWrapper(z.open(max(z.infolist(), key=lambda m: m.file_size)), encoding="utf-8-sig", errors="replace") as f:
            rows = csv.reader(f)
            if next(rows)[:6] != ["ip","time","method","url","protocol","status"]:
                raise ValueError("Unexpected schema")
            for r in rows:
                if len(r) != 13 or r[11] not in ("0", "1") or not r[0] or not r[5].isdecimal():
                    continue
                dt = datetime.fromisoformat(r[1])
                if dt.tzinfo is None:
                    raise ValueError("Unzoned event")
                writer.add("external", r[0], int(dt.timestamp()), r[3], r[2], int(r[5]), int(r[11]))


def build(root, dest):
    inputs = json.loads(Path(__file__).with_name("behavior-results.json").read_text())["inputs"]
    for name, expected in inputs.items():
        if file_hash(root/name) != expected:
            raise ValueError("Input changed")
    writer = Writer(dest)
    try:
        atlas(records(root), writer)
        print(writer.counts, flush=True)
        external(root/"zaker-labels.zip", writer)
    finally:
        writer.close()
    print(writer.counts, flush=True)
    (dest/"ready.json").write_text(json.dumps(writer.counts))
