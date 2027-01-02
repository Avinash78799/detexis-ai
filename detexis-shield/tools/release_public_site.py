"""Stage only the committed public site. Publishing is opt-in after verification."""
import argparse
from hashlib import sha256
from pathlib import Path
import json
import re
import subprocess
from tempfile import TemporaryDirectory

ROOT = Path(__file__).resolve().parents[1]
REQUIRED = {"index.html", "_headers", "shield.css", "shield.js", "mark.svg",
            "dm-sans.woff2", "OFL.txt", "file-check.html", "file-check.js", "file-check.css"}


def committed_files():
    def git(*args):
        return subprocess.check_output(["git", *args], cwd=ROOT)

    prefix = git("rev-parse", "--show-prefix").decode().strip()
    tree = git("rev-parse", "HEAD:" + prefix + "netlify-site").decode().strip()
    entries = git("ls-tree", "-rz", "--full-tree", tree)
    files = {}
    for entry in entries.split(b"\0"):
        if not entry:
            continue
        meta, name = entry.decode().split("\t", 1)
        mode, kind, oid = meta.split()
        if (mode != "100644" or kind != "blob" or
                (name not in REQUIRED and not re.fullmatch(
                    r"downloads/(detexis_shield-[0-9.]+-py3-none-any\.whl|sdk-[0-9.]+-benchmark\.json)", name))):
            raise ValueError("Unexpected public file")
        files[name] = git("cat-file", "blob", oid)
    return files


def verify(folder, files):
    if not REQUIRED.issubset(files) or not all(files.values()):
        raise ValueError("Empty or incomplete public site")
    urls = re.findall(rb'downloads/[a-zA-Z0-9_.-]+', files["index.html"])
    if not any(url.endswith(b".whl") for url in urls) or any(url.decode() not in files for url in urls):
        raise ValueError("Missing a linked download")
    wheels = re.findall(rb"(downloads/[a-zA-Z0-9_.-]+[.]whl)#sha256=([a-f0-9]{64})", files["index.html"])
    if not wheels or any(sha256(files[path.decode()]).hexdigest() != digest.decode() for path, digest in wheels):
        raise ValueError("SDK wheel differs from the installation checksum")
    if b'href="/file-check"' not in files["index.html"] or b'id="local-check"' not in files["file-check.html"]:
        raise ValueError("Missing file checker navigation")
    actual = set()
    for path in folder.rglob("*"):
        if path.is_symlink():
            raise ValueError("Links cannot be published")
        if path.is_file():
            name = path.relative_to(folder).as_posix()
            if name not in files or path.read_bytes() != files[name]:
                raise ValueError("Unexpected or altered release file")
            actual.add(name)
    if actual != set(files):
        raise ValueError("Incomplete staged site")


def stage(folder):
    files = committed_files()
    folder.mkdir(exist_ok=False)
    for name, data in files.items():
        path = folder/name
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(data)
    verify(folder, files)
    print("Verified", len(files), "committed public files", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--publish", action="store_true", help="Publish the verified site on Netlify")
    parser.add_argument("--cli", default="netlify")
    args = parser.parse_args()
    with TemporaryDirectory(prefix="shield-netlify-") as tmp:
        folder = Path(tmp)/"public"
        stage(folder)
        if args.publish:
            sites = json.loads(subprocess.check_output([args.cli, "sites:list", "--json"]))
            targets = [s for s in sites if s.get("name") == "detexis-shield" and
                       s.get("ssl_url") == "https://detexis-shield.netlify.app" and s.get("account_type") == "Free"]
            if len(targets) != 1 or not targets[0].get("id"):
                raise ValueError("Could not verify the free Netlify destination")
            subprocess.run([args.cli, "deploy", "--dir", str(folder), "--site", targets[0]["id"],
                            "--prod", "--no-build"], check=True)
