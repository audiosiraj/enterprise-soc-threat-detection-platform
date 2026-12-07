"""Phase 9: incident report generator (spec Module 6).

Typical use:
    from soc_engine.reports import build_report, investigate, render_markdown
    for investigation in investigate(events, environment, allowlist, baseline, store):
        print(render_markdown(build_report(investigation, environment, ["file.jsonl"])))
"""

from soc_engine.reports.content import (
    DECISIONS,
    RESPONSE,
    VERDICTS,
    Conclusion,
    Investigation,
    build_report,
    investigate,
    suggestion,
)
from soc_engine.reports.markdown import Markdown, defang, defang_indicator, safe
from soc_engine.reports.render import (
    DEFAULT_OUTPUT_DIR,
    REQUIRED_FIELDS,
    missing_fields,
    render_markdown,
    write_report,
)

__all__ = [
    "DECISIONS",
    "DEFAULT_OUTPUT_DIR",
    "REQUIRED_FIELDS",
    "RESPONSE",
    "VERDICTS",
    "Conclusion",
    "Investigation",
    "Markdown",
    "build_report",
    "defang",
    "defang_indicator",
    "investigate",
    "missing_fields",
    "render_markdown",
    "safe",
    "suggestion",
    "write_report",
]
