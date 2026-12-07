"""Command line: python -m soc_engine.mitre FILE [FILE ...] [--json] [--layers DIR]

Parses the files together (one environment), detects, correlates, and prints each incident's
ATT&CK techniques in matrix order: the tactic, why the evidence supports the technique, and the
evidence events. --layers DIR also writes one ATT&CK Navigator layer per incident.
"""

import argparse
import json
import sys
from pathlib import Path

from soc_engine.correlation import correlate
from soc_engine.mitre.attack import load_catalogue
from soc_engine.mitre.mapper import map_incident
from soc_engine.mitre.navigator import incident_layer, layer_json
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules

SHOWN_EVIDENCE = 5  # evidence references printed per technique in the text output


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.mitre",
        description="Map each incident's alerts to MITRE ATT&CK, with the evidence for every mapping.",
    )
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    arg_parser.add_argument("--json", action="store_true", help="print one JSON object per incident")
    arg_parser.add_argument("--layers", type=Path, metavar="DIR",
                            help="also write an ATT&CK Navigator layer per incident into DIR")
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # log text may hold characters a console cannot show
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        catalogue = load_catalogue()
        events = [event for file_name in args.files for event in parse_file(file_name)]
        if args.layers:
            args.layers.mkdir(parents=True, exist_ok=True)
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1

    for incident in correlate(run_rules(events), events):
        findings = map_incident(incident, catalogue)
        if args.layers:
            path = args.layers / f"{incident.incident_id}.json"
            path.write_text(layer_json(incident_layer(incident, findings, catalogue)), encoding="utf-8", newline="\n")
            print(f"wrote {path}", file=sys.stderr)
        if args.json:
            print(json.dumps({"incident_id": incident.incident_id, "title": incident.title,
                              "techniques": [finding.to_dict() for finding in findings]}))
            continue
        print(f"{incident.incident_id}  {incident.title}")
        for finding in findings:
            technique = finding.technique
            print(f"  {finding.tactic.name:<20} {technique.technique_id:<10} {technique.full_name}"
                  f"  [{', '.join(finding.alert_refs)}: {', '.join(finding.rule_ids)}]")
            for rationale in finding.rationales:
                print(f"      why: {rationale}")
            shown = ", ".join(finding.evidence[:SHOWN_EVIDENCE])
            more = len(finding.evidence) - SHOWN_EVIDENCE
            print(f"      evidence: {shown}{f' (+{more} more)' if more > 0 else ''}")
        print()
    print(f"ATT&CK Enterprise v{catalogue.version}. {catalogue.copyright}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
