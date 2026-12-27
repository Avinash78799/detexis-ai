"""Build a source-only Railway upload directory, outside the checkout."""
from pathlib import Path
import shutil
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]


def stage(dest):
    dest = dest.resolve()
    if dest.is_relative_to(ROOT.parent) or dest.exists():
        raise ValueError("Choose a new staging directory outside the repository")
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
    (dest / "Dockerfile").write_text(base + """
RUN apt-get update && apt-get install -y --no-install-recommends redis-server && rm -rf /var/lib/apt/lists/*
COPY web.py /srv/web.py
USER 10001
CMD ["python", "-u", "web.py"]
""", encoding="utf-8")
    for name in ("web.py", "railway.json"):
        shutil.copyfile(HERE / name, dest / name)


if __name__ == "__main__":
    stage(Path(sys.argv[1]))
