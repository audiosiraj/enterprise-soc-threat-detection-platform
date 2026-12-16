"""Every relative link in the repository's Markdown files points at something that exists.

The README, the architecture diagrams and the scenario reports are what a reader of the GitHub
repository sees first, so a link to a missing file or heading is a visible fault. External links
(https://...) are not checked: the tests never use the network.
"""

import re
from functools import lru_cache  # remembers a function's result for each argument it was given
from pathlib import Path
from urllib.parse import unquote  # turns "%20" in a link back into a space

import pytest

REPO = Path(__file__).resolve().parents[2]

# Folders that are not part of the published repository (git-ignored downloads, caches, outputs).
SKIP_PARTS = {".git", ".venv", ".pytest_cache", "__pycache__", "datasets", "output", "live-state"}

FENCE = re.compile(r"^\s*(```|~~~)")
INLINE_CODE = re.compile(r"`[^`]*`")
# [text](target) or ![alt](target), with an optional "title" after the target.
INLINE_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
# [label]: target, a reference-style link definition.
REFERENCE_LINK = re.compile(r"^\s*\[[^\]]+\]:\s*(\S+)")
HEADING = re.compile(r"^\s{0,3}#{1,6}\s+(.*?)\s*#*\s*$")
HTML_ANCHOR = re.compile(r"<a\s+(?:id|name)=\"([^\"]+)\"")
LINK_IN_HEADING = re.compile(r"\[([^\]]*)\]\([^)]*\)")


def markdown_files(root: Path = REPO) -> list[Path]:
    return sorted(path for path in root.rglob("*.md")
                  if not SKIP_PARTS.intersection(path.relative_to(root).parts))


def prose_lines(text: str) -> list[tuple[int, str]]:
    """(line number, line) for every line outside fenced code blocks."""
    lines, in_fence = [], False
    for number, line in enumerate(text.splitlines(), start=1):
        if FENCE.match(line):
            in_fence = not in_fence
            continue
        if not in_fence:
            lines.append((number, line))
    return lines


def slug(heading: str) -> str:
    """The anchor GitHub gives a heading: lower case, punctuation removed, spaces to hyphens.

    Text inside `code` stays in the anchor; only the backticks go (they are punctuation).
    """
    text = LINK_IN_HEADING.sub(r"\1", heading).lower()
    kept = "".join(ch for ch in text if ch.isalnum() or ch in " -_")
    return kept.replace(" ", "-")


@lru_cache(maxsize=None)
def anchors(path: Path) -> frozenset[str]:
    """Every heading anchor of a Markdown file (GitHub numbers repeats: name, name-1, ...)."""
    found: set[str] = set()
    seen: dict[str, int] = {}
    for _, line in prose_lines(path.read_text(encoding="utf-8")):
        found.update(HTML_ANCHOR.findall(line))
        match = HEADING.match(line)
        if not match:
            continue
        base = slug(match.group(1))
        count = seen.get(base, 0)
        seen[base] = count + 1
        found.add(base if count == 0 else f"{base}-{count}")
    return frozenset(found)


def link_targets(path: Path) -> list[tuple[int, str]]:
    targets = []
    for number, line in prose_lines(path.read_text(encoding="utf-8")):
        line = INLINE_CODE.sub("", line)  # a link written inside `code` is only an example
        targets.extend((number, target) for target in INLINE_LINK.findall(line))
        reference = REFERENCE_LINK.match(line)
        if reference:
            targets.append((number, reference.group(1)))
    return targets


def problems(path: Path, root: Path = REPO) -> list[str]:
    """One line per broken relative link in the file."""
    found = []
    for number, target in link_targets(path):
        if re.match(r"^[a-z][a-z0-9+.-]*:", target, re.IGNORECASE):
            continue  # https:, mailto: and other external links
        file_part, _, anchor = target.partition("#")
        file_part = unquote(file_part)
        if not file_part:
            linked = path
        elif file_part.startswith("/"):
            linked = root / file_part.lstrip("/")
        else:
            linked = path.parent / file_part
        where = f"{path.relative_to(root).as_posix()}:{number}: {target}"
        if not linked.exists():
            found.append(f"{where} (no such file or folder)")
        elif anchor and linked.suffix == ".md" and unquote(anchor).lower() not in anchors(linked.resolve()):
            found.append(f"{where} (no such heading)")
    return found


# parametrize runs the test once per file, so a failure names the file it is about.
@pytest.mark.parametrize("path", markdown_files(), ids=lambda path: path.relative_to(REPO).as_posix())
def test_relative_links_resolve(path: Path) -> None:
    assert problems(path) == []


def test_the_portfolio_documents_are_checked() -> None:
    checked = {path.relative_to(REPO).as_posix() for path in markdown_files()}
    for name in ("README.md", "architecture/README.md", "documentation/demo-video-plan.md",
                 "detection-engine/README.md", "scenarios/brute-force/README.md"):
        assert name in checked


@pytest.mark.parametrize(("heading", "expected"), [
    ("Item 5: live feed (`soc_engine.live`)", "item-5-live-feed-soc_enginelive"),
    ("3. Enterprise SOC architecture", "3-enterprise-soc-architecture"),
    ("Scenario 1 — Brute force attack detection", "scenario-1--brute-force-attack-detection"),
    ("MITRE ATT&CK mapping", "mitre-attck-mapping"),
    ("See [the plan](plan.md) first", "see-the-plan-first"),
])
def test_slug_matches_github(heading: str, expected: str) -> None:
    assert slug(heading) == expected


def test_broken_links_are_found_and_code_is_ignored(tmp_path: Path) -> None:
    (tmp_path / "other.md").write_text("# Other page\n\n## Same\n\n## Same\n", encoding="utf-8")
    page = tmp_path / "page.md"
    page.write_text(
        "# Page\n"
        "[ok](other.md#other-page) [repeat](other.md#same-1) [self](#page) [web](https://example.org)\n"
        "[missing](nowhere.md) [bad anchor](other.md#not-there)\n"
        "`[in code](ignored.md)`\n"
        "```\n[in a fence](ignored.md)\n```\n",
        encoding="utf-8")
    assert problems(page, root=tmp_path) == [
        "page.md:3: nowhere.md (no such file or folder)",
        "page.md:3: other.md#not-there (no such heading)",
    ]
