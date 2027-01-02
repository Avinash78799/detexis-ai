"""Build a source-only Railway upload directory, outside the checkout."""
import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def stage(dest, reviewed=None, *, public=False):
    dest = dest.resolve()
    if dest.is_relative_to(ROOT.parent) or dest.exists():
        raise ValueError("Choose a new staging directory outside the repository")
    promotion = ""
    if reviewed is not None:
        # Never accept a pickle or copy the private review records into an image.
        path = reviewed.resolve()
        report = json.loads((path / "metadata.json").read_text(encoding="utf-8"))
        if report.get("model_kind") != "frozen_url" or not report.get("dataset_sha256"):
            raise ValueError("Only a reviewed frozen URL report can be staged")
        sys.path[:0] = [str(ROOT / "backend"), str(ROOT / "sensor-sdk")]
        from app.ml_runtime import load_model
        _, checked = load_model(str(path))
        if checked != report:
            raise ValueError("Evaluation changed during staging")
        promotion = "COPY metadata.json /srv/evaluated/metadata.json\nENV SHIELD_MODEL_DIR=/srv/evaluated\n"
    files = subprocess.check_output([
        "git", "ls-files", "--", "backend/app", "backend/migrations",
        "backend/create_site.py", "backend/alembic.ini", "backend/requirements.txt",
        "sensor-sdk/pyproject.toml", "sensor-sdk/detexis_shield", "ml/requirements.txt",
    ], cwd=ROOT, text=True).splitlines()
    for name in files:
        source = ROOT / name
        if (not source.resolve().is_relative_to(ROOT) or source.is_symlink()
                or source.suffix not in {".py", ".html", ".js", ".css", ".svg", ".woff2", ".md",
                                         ".json", ".txt", ".ini", ".toml", ".mako"}):
            raise ValueError("Unexpected release file")
        target = dest / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    base = (ROOT / "backend/Dockerfile").read_text().split("USER 10001")[0]
    if "useradd" not in base or "CMD " in base:
        raise ValueError("Review the base Dockerfile before staging")
    (dest / "Dockerfile").write_text("FROM postgres:16-bookworm AS pgtools\n" + base + """
RUN apt-get update && apt-get install -y --no-install-recommends redis-server libpq5 liblz4-1 libzstd1 && rm -rf /var/lib/apt/lists/*
COPY --from=pgtools /usr/lib/postgresql/16/bin/pg_dump /usr/local/bin/pg_dump
RUN pg_dump --version && pip install --only-binary=:all: --no-cache-dir boto3==1.45.8 pyrage==1.4.0
COPY web.py backup.py /srv/
""" + ("ENV SHIELD_REGISTRATION=public\n" if public else "") + promotion + """USER 10001
CMD ["python", "-u", "web.py"]
""", encoding="utf-8")
    for name in ("web.py", "backup.py", "railway.json"):
        shutil.copyfile(HERE / name, dest / name)
    if reviewed is not None:
        (dest / "metadata.json").write_text(json.dumps(report, allow_nan=False), encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--reviewed", type=Path)
    parser.add_argument("--public", action="store_true", help="Enable self-service account creation")
    args = parser.parse_args()
    stage(args.destination, args.reviewed, public=args.public)
