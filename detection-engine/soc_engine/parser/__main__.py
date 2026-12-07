"""Command line: python -m soc_engine.parser FILE [FILE ...] [--summary] [--limit N]

Prints one JSON object per normalised event (JSON lines), or counts per Event ID with --summary.
"""

import argparse
import json
import sys
from collections import Counter

from soc_engine.parser.normaliser import parse_file


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.parser", description="Normalise Windows event logs."
    )
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files")
    arg_parser.add_argument("--summary", action="store_true", help="print counts, not events")
    arg_parser.add_argument("--limit", type=int, help="read at most N events per file")
    args = arg_parser.parse_args(argv)

    counts = Counter()
    for file_name in args.files:
        try:
            for number, event in enumerate(parse_file(file_name), start=1):
                if args.limit is not None and number > args.limit:
                    break
                if args.summary:
                    counts[(event.source, event.event_id, event.action or "-")] += 1
                else:
                    print(json.dumps(event.to_dict()))
        except (OSError, ValueError) as error:
            print(f"error: {file_name}: {error}", file=sys.stderr)
            return 1

    if args.summary:
        for (source, event_id, action), count in sorted(counts.items()):
            print(f"{count:6}  {source:13} {event_id:5}  {action}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
