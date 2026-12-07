"""Command line: python -m soc_engine.assistant FILE... [options]

Runs the whole engine over the files (one environment), then asks the assistant about each
incident. Output goes to ai-investigation/output/ (git-ignored), apart from the reports.

    --backend NAME      mock (default) or mock-fooled: test doubles, not language models
                        ollama: a local model through Ollama on this computer; the test double
                          answers (labelled) if Ollama is not running, unless --no-fallback
                        external: an external service. Off unless config/assistant.yml switches
                          it on, and only for the public sample datasets (SHA-256 checked)
    --config FILE       backend settings (default: config/assistant.yml)
    --show-prompt       print exactly what would be sent to a model, and send nothing
    --incident ID       only this incident
    --stdout / --json   print the Markdown, or one JSON result per line, instead of writing files
"""

import argparse
import json
import sys
from datetime import datetime
from pathlib import Path

from soc_engine.assistant.backends import BackendError
from soc_engine.assistant.choose import BACKEND_NAMES, get_backend
from soc_engine.assistant.core import DEFAULT_OUTPUT_DIR, ask_assistant, result_markdown, save_result
from soc_engine.assistant.prompt import build_prompt
from soc_engine.assistant.settings import DEFAULT_SETTINGS_PATH, load_settings
from soc_engine.falsepositives import load_allowlist, load_baseline
from soc_engine.parser import parse_file
from soc_engine.reports import build_report, investigate
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Environment, load_environment
from soc_engine.threatintel import load_feeds


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(prog="python -m soc_engine.assistant",
                                         description="Ask the AI assistant about each incident (spec Part 7).")
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    arg_parser.add_argument("--backend", choices=BACKEND_NAMES, default="mock",
                            help="mock backends are test doubles; external is off unless the config enables it")
    arg_parser.add_argument("--config", type=Path, default=DEFAULT_SETTINGS_PATH, help="backend settings file")
    arg_parser.add_argument("--no-fallback", action="store_true",
                            help="ollama: stop if Ollama is not running, instead of using the test double")
    arg_parser.add_argument("--incident", help="only this incident ID")
    arg_parser.add_argument("--out", type=Path, default=DEFAULT_OUTPUT_DIR, help="folder for the results")
    output = arg_parser.add_mutually_exclusive_group()
    output.add_argument("--show-prompt", action="store_true", help="print the prompt; send nothing")
    output.add_argument("--stdout", action="store_true", help="print the Markdown instead of writing files")
    output.add_argument("--json", action="store_true", help="print one JSON result per line")
    arg_parser.add_argument("--baseline", type=Path, help="a baseline file for the false-positive review")
    arg_parser.add_argument("--generated-at", help="fixed time (UTC, ISO 8601), for reproducible output")
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")

    external = args.backend == "external"
    try:
        generated_at = datetime.fromisoformat(args.generated_at.replace("Z", "+00:00")) if args.generated_at else None
        if generated_at is not None and generated_at.utcoffset() is None:
            raise ValueError("--generated-at needs a time zone, e.g. 2026-01-12T13:00:00Z")
        if external and args.baseline:
            raise PermissionError("--baseline cannot be used with the external backend: a baseline describes "
                                  "your own environment, and only public sample data may leave this computer")
        backend = None  # --show-prompt sends nothing, so it needs no backend
        if not args.show_prompt:
            # Before the files are read: the external backend checks their SHA-256 first.
            backend = get_backend(args.backend, load_settings(args.config), args.files,
                                  fallback=False if args.no_fallback else None)
        environment = load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file() else Environment()
        baseline = load_baseline(args.baseline) if args.baseline else None
        events = [event for file_name in args.files for event in parse_file(file_name)]
        investigations = investigate(events, environment, load_allowlist(), baseline, load_feeds())
    except (OSError, ValueError, BackendError) as error:  # PermissionError is a kind of OSError
        print(f"error: {error}", file=sys.stderr)
        return 1
    if args.incident and not any(item.incident.incident_id == args.incident for item in investigations):
        print(f"error: no incident {args.incident} in these files", file=sys.stderr)
        return 1

    if backend is not None:
        print(f"backend: {backend.description}", file=sys.stderr)
        if external:
            print(f"external: {len(backend.public_sources)} verified public dataset file(s); the "
                  "pseudonymised prompts leave this computer", file=sys.stderr)
    sources = [Path(name).name for name in args.files]
    skipped = 0
    for investigation in investigations:
        incident_id = investigation.incident.incident_id
        if args.incident and incident_id != args.incident:
            continue
        if investigation.review.outcome == "suppressed" and not args.incident:
            skipped += 1
            continue
        report = build_report(investigation, environment, sources, None, generated_at)
        if args.show_prompt:
            prompt = build_prompt(report)
            print(f"===== SYSTEM =====\n{prompt.system}\n===== USER =====\n{prompt.user}\n")
            continue
        result = ask_assistant(report, backend, allow_external=external, generated_at=generated_at)
        if args.json:
            print(json.dumps(result.to_dict()))
        elif args.stdout:
            print(result_markdown(result))
        else:
            _json_path, markdown_path = save_result(result, args.out)
            print(f"{report['priority']}  {incident_id}  answer {result.status}: {markdown_path}")
    if skipped:
        print(f"skipped {skipped} suppressed incident(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
