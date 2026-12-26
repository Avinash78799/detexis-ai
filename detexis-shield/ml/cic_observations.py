"""Reproduce the private Thursday feature input from four hash-pinned windows."""
import csv
from collections import defaultdict
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import subprocess
import sys
from zipfile import ZipFile

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "sensor-sdk"))
from audit_csic import project, file_hash
from audit_cic_http import values

FIELDS = ("frame.number", "frame.time_epoch", "tcp.stream", "ip.src", "ip.dst",
          "tcp.srcport", "tcp.dstport", "http.request.method", "http.request.uri", "http.user_agent")


def decode(path, image, transform=None):
    args = ["docker", "run", "--rm", "--pull", "never", "-i", "--read-only", "--network", "none",
            "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--memory", "512m",
            "--user", "65534:65534", "--tmpfs", "/tmp:rw,size=16m", image, "tshark", "-n", "-r", "-",
            "-o", "tcp.reassemble_out_of_order:TRUE", "-Y", "http.request", "-T", "ek"]
    for name in FIELDS:
        args.extend(["-e", name])
    with path.open("rb") as src:
        output = subprocess.run(args, stdin=src, capture_output=True, timeout=120, check=True)
    for line in output.stdout.splitlines():
        layers = json.loads(line).get("layers")
        if not layers:
            continue
        *required, ua = [values(layers, name.replace(".", "_")) for name in FIELDS]
        if any(len(x) != 1 for x in required) or len(ua) > 1:
            continue
        _, stamp, _, src, dst, sport, dport, _, uri = [x[0] for x in required]
        if not all(x.isascii() for x in [uri, *ua]):
            continue
        try:
            request = project({"target": uri, "ua": (ua or [""])[0][:512]})
        except ValueError:
            continue
        yield tuple(sorted(((src, sport), (dst, dport)))), float(stamp), (transform(request) if transform else request["features"])


def unique_label(flows, stamp):
    candidates = [label for start, duration, label in flows if start <= stamp < start + 60 + duration]
    return candidates[0] if len(candidates) == 1 else None


def join(root, archive, image, transform=None):
    manifest = json.loads(Path(__file__).with_name("cic-thursday-windows.json").read_text())
    if file_hash(archive) != manifest["flow_archive_sha256"]:
        raise ValueError("Unexpected flow archive")
    requests = []
    for window in manifest["windows"]:
        path = root / (window["utc_target"].replace(":", "") + ".pcapng")
        if file_hash(path) != window["pcap_sha256"]:
            raise ValueError("Unexpected window")
        requests.extend(decode(path, image, transform))
    wanted = {key for key, _, _ in requests}
    flows = defaultdict(list)
    with ZipFile(archive) as z:
        member, = [m for m in z.namelist() if "Thursday" in m and "Morning" in m and "__MAC" not in m]
        with z.open(member) as stream:
            reader = csv.DictReader(io.TextIOWrapper(stream, encoding="cp1252"))
            reader.fieldnames = [k.strip() for k in reader.fieldnames]
            for row in reader:
                key = tuple(sorted(((row["Source IP"], row["Source Port"]),
                                    (row["Destination IP"], row["Destination Port"]))))
                if row["Protocol"] != "6" or key not in wanted:
                    continue
                duration = int(row["Flow Duration"]) / 1e6
                if duration < 0:
                    continue
                label = row["Label"].strip()
                if label != "BENIGN":
                    label = next(x for x in ("Brute Force", "XSS", "Sql Injection") if x in label)
                minute = datetime.strptime(row["Timestamp"], "%d/%m/%Y %H:%M")
                # Use the previously audited UTC offset and minute uncertainty.
                start = minute.replace(tzinfo=timezone.utc).timestamp() + 3 * 3600
                flows[key].append((start, duration, label))
    return [[lab, dict(sorted(features.items()))] for key, stamp, features in requests
            if (lab := unique_label(flows[key], stamp)) is not None]


if __name__ == "__main__":
    data = join(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3])
    with Path(sys.argv[4]).open("x", encoding="utf8") as out:
        json.dump(data, out)
