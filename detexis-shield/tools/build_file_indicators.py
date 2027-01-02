"""Build the offline browser catalog from pinned ESET hash lists only."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import re
import sys
import time
import httpx

REVISION = "b32ec0c4fba9c45421d72749fe09ae8b703d318f"
UPSTREAM = "https://github.com/eset/malware-ioc"
STATIC = Path(__file__).resolve().parents[1] / "backend/app/static"


def parse(data):
    rows = data.decode("utf-8-sig").lower().splitlines()
    return {s.strip() for s in rows if re.fullmatch("[0-9a-f]{64}", s.strip())}


def build(cache):
    cache.mkdir(parents=True, exist_ok=True)
    with httpx.Client(timeout=40) as client:
        def get(url, filename, limit):
            dest = cache / filename
            if dest.exists():
                return dest.read_bytes()
            for attempt in range(3):
                try:
                    with client.stream("GET", url) as response:
                        response.raise_for_status()
                        data = bytearray()
                        for chunk in response.iter_bytes():
                            data.extend(chunk)
                            if len(data) > limit:
                                raise ValueError("Source too large")
                    dest.write_bytes(data)
                    return bytes(data)
                except httpx.HTTPError:
                    if attempt == 2:
                        raise
                    time.sleep(2 ** attempt)
        tree = json.loads(get("https://api.github.com/repos/eset/malware-ioc/git/trees/" +
                              REVISION + "?recursive=1", REVISION+".json", 2_000_000))
        if tree["truncated"]:
            raise ValueError("Incomplete tree")
        sources = [item for item in tree["tree"] if item["type"] == "blob" and
                   re.fullmatch(r"[a-zA-Z0-9_./ -]+/samples\.sha256", item["path"])
                   and ".." not in item["path"] and item["size"] > 0]
        print("Pinned lists", len(sources), flush=True)
        def read(item):
            data = get("https://raw.githubusercontent.com/eset/malware-ioc/"+REVISION+"/"+item["path"],
                       item["sha"]+".txt", 4_000_000)
            if len(data) != item["size"]:
                raise ValueError("Unexpected source size")
            return data
        license_text = read(next(item for item in tree["tree"] if item["path"] == "LICENSE"))
        with ThreadPoolExecutor(max_workers=5) as pool:
            groups = list(pool.map(read, sources))
    hashes = sorted(set().union(*(parse(data) for data in groups)))
    if len(hashes) < 100 or len(hashes) > 100000:
        raise ValueError("Unexpected catalog size")
    output = dict(revision=REVISION, source=UPSTREAM, sha256=hashes)
    raw = (json.dumps(output, indent=1)+"\n").encode("ascii")
    if (sha256(raw).hexdigest() != "1c0b33896335a59af2efee94a205fbcd89825ec9220f596d9eada0f33f2c9845"
            or sha256(license_text).hexdigest() != "995182e185856186fbbe49f150409ae026aa4cda7e94f83c6ed737cbb77fa9c7"):
        raise ValueError("Review the source revision, normalized hashes and license before changing the pins")
    (STATIC/"eset-license.txt").write_bytes(license_text)
    (STATIC/"file-indicators.json").write_bytes(raw)
    print("Unique hashes", len(hashes), "bytes", len(raw), "digest", sha256(raw).hexdigest())


if __name__ == "__main__":
    build(Path(sys.argv[1]))
