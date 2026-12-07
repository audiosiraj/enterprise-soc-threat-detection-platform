"""Command line: python -m soc_engine.rules FILE [FILE ...] [--json] [--rule RULE_ID]

Runs the detection rules on each file separately and prints one line (or JSON object) per
alert. The number of alerts per file goes to stderr, so --json output stays clean.
"""

import argparse
import json
import sys

from soc_engine.parser import parse_file
from soc_engine.rules.base import iso_utc
from soc_engine.rules.engine import ALL_RULES, run_rules


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.rules", description="Run the detection rules on Windows event logs."
    )
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files")
    arg_parser.add_argument("--json", action="store_true", help="print one JSON object per alert")
    arg_parser.add_argument(
        "--rule", action="append", metavar="RULE_ID", help="run only this rule (repeat for more)"
    )
    args = arg_parser.parse_args(argv)

    rules = list(ALL_RULES)
    if args.rule:
        wanted = {rule_id.upper() for rule_id in args.rule}
        rules = [rule for rule in ALL_RULES if rule.rule_id in wanted]
        unknown = sorted(wanted - {rule.rule_id for rule in rules})
        if unknown:
            print(f"error: unknown rule ID: {', '.join(unknown)}", file=sys.stderr)
            return 2

    for file_name in args.files:
        try:
            alerts = run_rules(parse_file(file_name), rules)
        except (OSError, ValueError) as error:
            print(f"error: {file_name}: {error}", file=sys.stderr)
            return 1
        for alert in alerts:
            if args.json:
                print(json.dumps(alert.to_dict()))
            else:
                print(f"{iso_utc(alert.first_seen)}  {alert.rule_id:<12} {alert.base_severity:<9} {alert.summary}")
        print(f"{file_name}: {len(alerts)} alert(s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
