"""Run review tools against the existing computer-hosted Shield database."""

import argparse
import os
from pathlib import Path

from computer import ENV, compose, prepare_env


# Keep data off the command line and use the CLI modules in the installed API.
CONTAINER_RUNNER = """
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import runpy
import sys

module, site_id, *values = sys.argv[1:]
with TemporaryDirectory(prefix="shield-review-") as private:
    source = Path(private) / "review.json"
    output = Path(private) / "result"
    if module != "app.sample_review":
        source.write_bytes(sys.stdin.buffer.read())
    if module == "app.sample_review":
        start, end, size, seed = values
        cli = ["--size", size, "--seed", seed, "--", site_id, start, end, str(output)]
    elif module == "app.measure_review":
        cli = ["--", site_id, str(source), str(output)]
    else:
        dataset, = values
        cli = ["--from-sample", "--", site_id, str(source), dataset, str(output)]
    sys.argv = [module, *cli]
    with redirect_stdout(sys.stderr):
        runpy.run_module(module, run_name="__main__")
    sys.stdout.buffer.write(output.read_bytes())
"""


def run_review(args):
    if args.output.exists():
        raise FileExistsError(f"Review output already exists: {args.output}")
    prepare_env(ENV, existing_volume=True)
    module = {
        "sample": "app.sample_review",
        "measure": "app.measure_review",
        "export": "app.export_training",
    }[args.action]
    values = []
    input_text = ""
    if args.action == "sample":
        values = [args.start, args.end, str(args.size), str(args.seed)]
    else:
        input_text = args.review.read_text(encoding="utf-8")
        if args.action == "export":
            values = [args.dataset]
    result = compose("exec", "-T", "api", "python", "-c", CONTAINER_RUNNER, module,
                     args.site_id, *values, input_text=input_text)
    if not result or not result.strip():
        raise RuntimeError("Shield review returned no output")
    output = args.output
    with open(output, "x", encoding="utf-8", newline="\n",
              opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("sample", "measure", "export"):
        command = commands.add_parser(action)
        command.add_argument("site_id")
        if action == "sample":
            command.add_argument("start")
            command.add_argument("end")
            command.add_argument("--size", type=int, default=250)
            command.add_argument("--seed", type=int, required=True)
        else:
            command.add_argument("review", type=Path)
            if action == "export":
                command.add_argument("dataset")
        command.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        run_review(args)
    except (RuntimeError, OSError, UnicodeError) as error:
        parser.exit(2, f"Review command failed: {error}\n")
    print("Wrote private Shield review output.")


if __name__ == "__main__":
    main()
