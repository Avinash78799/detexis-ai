"""Run review tools against the existing computer-hosted Shield database."""

import argparse
import json
import os
from pathlib import Path
from uuid import UUID

from computer import ENV, command, compose, prepare_env


# Keep data off the command line and use the CLI modules in the installed API.
CONTAINER_RUNNER = """
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import runpy
import sys

module, site_id, *values = sys.argv[1:]
with TemporaryDirectory(prefix="shield-review-") as private:
    source = Path(private) / "review.json"
    output = Path(private) / "result"
    sessions = Path(private) / "sessions.json"
    if module == "app.export_training" and len(values) == 2:
        review_text, session_map = json.load(sys.stdin)
        source.write_text(review_text, encoding="utf-8")
        sessions.write_text(json.dumps(session_map), encoding="utf-8")
    elif module != "app.sample_review":
        source.write_bytes(sys.stdin.buffer.read())
    if module == "app.sample_review":
        start, end, size, seed = values
        cli = ["--size", size, "--seed", seed, "--", site_id, start, end, str(output)]
    elif module == "app.measure_review":
        cli = ["--", site_id, str(source), str(output)]
    else:
        session_args = ["--sessions", str(sessions)] if sessions.exists() else []
        cli = ["--from-sample", *session_args, "--", site_id, str(source), values[0], str(output)]
    sys.argv = [module, *cli]
    with redirect_stdout(sys.stderr):
        runpy.run_module(module, run_name="__main__")
    sys.stdout.buffer.write(output.read_bytes())
"""


def selected_sessions(review_text, path):
    """Read a private UUID pair log locally. Send only reviewed pairs to the exporter."""
    try:
        review = json.loads(review_text)
        requests = review["requests"]
        wanted = {r["event_id"] for r in requests if r["label"] is not None}
        if (len(wanted) != len(requests) or review.get("population_requests") != len(requests)
                or review.get("sample_size") != len(requests)):
            raise RuntimeError("Session review needs every request in the window labeled exactly once.")
        selected = {}
        with path.open(encoding="utf-8") as stream:
            for line in stream:
                pair = json.loads(line)
                if not isinstance(pair, list) or len(pair) != 2:
                    raise ValueError
                for value in pair:
                    if not isinstance(value, str) or str(UUID(value)) != value or UUID(value).version != 4:
                        raise ValueError
                event, session = pair
                if session == event or session in wanted:
                    raise ValueError
                if event in wanted and selected.setdefault(event, session) != session:
                    raise ValueError
    except (ValueError, TypeError, KeyError) as error:
        raise RuntimeError("Invalid review or conflicting UUID4 pairs in session log.") from error
    if not wanted or set(selected) != wanted:
        raise RuntimeError("Session log must cover every labeled request.")
    return selected


def run_review(args):
    if args.output.exists():
        raise FileExistsError(f"Review output already exists: {args.output}")
    if not args.beta:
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
            if args.session_log:
                pairs = selected_sessions(input_text, args.session_log)
                input_text = json.dumps([input_text, pairs])
                values.append("with_sessions")
    runner = ("python", "-c", CONTAINER_RUNNER, module, args.site_id, *values)
    if args.beta:
        result = command("exec", "-i", "detexis-shield-beta-api-1", *runner, input_text=input_text)
    else:
        result = compose("exec", "-T", "api", *runner, input_text=input_text)
    if not result or not result.strip():
        raise RuntimeError("Shield review returned no output")
    output = args.output
    with open(output, "x", encoding="utf-8", newline="\n",
              opener=lambda path, flags: os.open(path, flags, 0o600)) as stream:
        stream.write(result)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--beta", action="store_true", help="Use the installed invite beta API container")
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
                command.add_argument("--session-log", type=Path, help="Private JSONL of [event UUID, session UUID]")
        command.add_argument("output", type=Path)
    args = parser.parse_args()
    try:
        run_review(args)
    except (RuntimeError, OSError, UnicodeError) as error:
        parser.exit(2, f"Review command failed: {error}\n")
    print("Wrote private Shield review output.")


if __name__ == "__main__":
    main()
