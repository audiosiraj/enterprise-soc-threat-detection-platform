"""Command line: python -m soc_engine.threatintel FILE [FILE ...] [--feeds PATH] [--online] [--json]

Parses the files together (one environment), detects, correlates, enriches every indicator in
each incident's evidence, and shows how threat intelligence changes the incident's confidence.
Offline unless --online is given (see soc_engine.threatintel.online for what is sent).
"""

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

from soc_engine.correlation import correlate
from soc_engine.parser import parse_file
from soc_engine.rules import run_rules
from soc_engine.severity import DEFAULT_ENVIRONMENT_PATH, Environment, assess_incident, load_environment
from soc_engine.threatintel.cache import LookupCache
from soc_engine.threatintel.enrich import enrich_incident, intel_matches
from soc_engine.threatintel.feeds import DEFAULT_FEEDS_PATH, load_feeds
from soc_engine.threatintel.online import OnlineLookup, configured_providers


# How each indicator kind is counted in the summary line: (one, many).
KIND_LABELS = {
    "ip": ("IP", "IPs"), "domain": ("domain", "domains"), "url": ("URL", "URLs"),
    "md5": ("MD5 hash", "MD5 hashes"), "sha1": ("SHA1 hash", "SHA1 hashes"), "sha256": ("SHA256 hash", "SHA256 hashes"),
}


def plural(count: int, kind: str) -> str:
    one, many = KIND_LABELS.get(kind, (kind, kind + "s"))
    return f"{count} {one if count == 1 else many}"


def main(argv: list[str] | None = None) -> int:
    arg_parser = argparse.ArgumentParser(
        prog="python -m soc_engine.threatintel",
        description="Enrich each incident's indicators with threat intelligence (offline by default).",
    )
    arg_parser.add_argument("files", nargs="+", help=".evtx, or OTRF .json/.jsonl/.zip files (one environment)")
    arg_parser.add_argument("--feeds", type=Path, default=DEFAULT_FEEDS_PATH, help="the feeds.yml to use")
    arg_parser.add_argument("--online", action="store_true",
                            help="also query AbuseIPDB / VirusTotal (needs API keys; public indicators only)")
    arg_parser.add_argument("--max-lookups", type=int, default=20, help="most online requests in one run")
    arg_parser.add_argument("--json", action="store_true", help="print one JSON object per incident")
    args = arg_parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):  # log text may hold characters a console cannot show
        sys.stdout.reconfigure(errors="backslashreplace")

    try:
        store = load_feeds(args.feeds)
        environment = load_environment(DEFAULT_ENVIRONMENT_PATH) if DEFAULT_ENVIRONMENT_PATH.is_file() else Environment()
        events = [event for file_name in args.files for event in parse_file(file_name)]
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    online = None
    if args.online:
        providers = configured_providers()
        if not providers:
            print("error: --online needs ABUSEIPDB_API_KEY and/or VIRUSTOTAL_API_KEY "
                  "(environment or the git-ignored .env file)", file=sys.stderr)
            return 1
        online = OnlineLookup(providers, LookupCache(), max_lookups=args.max_lookups)
        print(f"online lookups: {', '.join(p.name for p in providers)} (public IPs, public domains and "
              "hashes only)", file=sys.stderr)

    for incident in correlate(run_rules(events), events):
        enrichments = enrich_incident(incident, store, online)
        matches = intel_matches(enrichments)
        before = assess_incident(incident, environment)
        after = assess_incident(incident, environment, intel_matches=matches)
        if args.json:
            print(json.dumps({
                "incident_id": incident.incident_id,
                "title": incident.title,
                "indicators_checked": len(enrichments),
                "enrichments": [item.to_dict() for item in enrichments if item.matches or item.online],
                "intel_matches": matches,
                "confidence_before": before.confidence.points,
                "confidence_after": after.confidence.points,
                "priority_before": before.priority,
                "priority_after": after.priority,
            }))
            continue
        kinds = Counter(item.indicator.kind for item in enrichments)
        checked = ", ".join(plural(count, kind) for kind, count in sorted(kinds.items())) or "none"
        print(f"{incident.incident_id}  {incident.title}")
        print(f"  checked {plural(len(enrichments), 'indicator')} ({checked}) against {', '.join(store.feeds)}")
        for item in enrichments:
            if not (item.matches or item.online):
                continue
            label = item.verdict.upper() if item.verdict else "context"
            print(f"  {label:<10} {item.indicator.kind:<7} {item.indicator.value}  seen: {item.seen_in()}")
            print(f"             {item.note}")
            for match in item.matches:
                print(f"             {match.describe()}")
            for result in item.online:
                print(f"             {result.provider}: {result.verdict}: {result.summary}"
                      f"{' (cached)' if result.cached else ''}")
        print(f"  confidence: {before.confidence.band} {before.confidence.points} -> "
              f"{after.confidence.band} {after.confidence.points}; priority {before.priority} -> {after.priority}")
        print()
    if online:
        print(f"online: {online.requests} request(s); {len(online.withheld)} indicator(s) withheld "
              f"(private, reserved or URLs); {len(online.skipped)} skipped by the run limit", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
