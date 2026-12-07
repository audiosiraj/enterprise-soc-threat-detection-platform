"""Safe Markdown for text that comes from logs.

Every report value taken from an event (command lines, user names, task names, URLs) is
attacker-controlled. Written into Markdown as-is, it could:
  - break the report's tables (|) or add headings and lists of its own
  - add clickable links ([text](http://...)), autolinks or raw HTML (<img src=...>) to a report
    that analysts and managers open in a browser
  - hide part of a file name with invisible or right-to-left override characters (U+202E, used
    to disguise file extensions: ATT&CK T1036.002)
safe() neutralises all of this. It shortens the text, shows invisible characters as (U+XXXX),
writes line breaks as \\n, defangs URLs (hxxp://, www[.]) so nobody clicks one by accident, and
backslash-escapes every ASCII punctuation character, which CommonMark guarantees is shown as
itself. The raw .md file is harder to read; the rendered report is exact.
"""

import re
import unicodedata

MAX_LENGTH = 300  # characters of one value; longer log text is cut and the cut is stated
# Unicode categories of characters that are invisible or change how text is laid out:
# Cc control, Cf format (zero-width, right-to-left override ...), Zl/Zp line and paragraph breaks.
INVISIBLE = {"Cc", "Cf", "Zl", "Zp"}
PUNCTUATION = re.compile(r"([!-/:-@\[-`{-~])")  # every ASCII punctuation character
URL_SCHEME = re.compile(r"\b(h)tt(ps?)://|\b(f)t(p)://", re.IGNORECASE)


class Markdown(str):
    """Text the report code built as Markdown on purpose (a link from the pinned ATT&CK data).

    A subclass of str: it behaves like text, but its type tells safe() not to escape it again.
    """


def shorten(text: str, limit: int = MAX_LENGTH) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]} ... ({len(text) - limit} more characters)"


def show_invisible(text: str) -> str:
    """Tabs become spaces, line breaks become \\n, other invisible characters become (U+XXXX)."""
    text = text.replace("\r\n", "\n").replace("\t", " ")
    shown = []
    for character in text:
        if character in "\r\n":
            shown.append("\\n")
        elif unicodedata.category(character) in INVISIBLE:
            shown.append(f"(U+{ord(character):04X})")
        else:
            shown.append(character)
    return "".join(shown)


def defang(text: str) -> str:
    """hxxp://, hxxps://, fxp:// and www[.]: still readable, no longer a link."""

    def replace(match: re.Match) -> str:
        if match.group(1):
            return f"{match.group(1)}xx{match.group(2)}://"
        return f"{match.group(3)}x{match.group(4)}://"

    text = URL_SCHEME.sub(replace, text)
    return re.sub(r"\b(www)\.", r"\1[.]", text, flags=re.IGNORECASE)


def defang_indicator(kind: str, value: str) -> str:
    """An indicator of compromise in the form reports use: 203.0.113[.]80, hxxp://evil[.]example/."""
    if kind in ("ip", "domain", "url", "cidr"):
        value = defang(value)
        last_dot = value.rfind(".")
        if last_dot > 0 and kind != "url":
            value = value[:last_dot] + "[.]" + value[last_dot + 1:]
        elif kind == "url":
            value = re.sub(r"^([a-z]+://[^/:]*)\.([^./:]+)", r"\1[.]\2", value, flags=re.IGNORECASE)
    return value


def escape(text: str) -> str:
    return PUNCTUATION.sub(r"\\\1", text)


def safe(value: object) -> str:
    """Any value as Markdown text that shows exactly what the log said, and nothing more."""
    if isinstance(value, Markdown):
        return value
    if value is None:
        return "-"
    return escape(defang(show_invisible(shorten(str(value)))))
