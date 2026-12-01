"""The one sanitiser for text that comes from evidence files.

Evidence is untrusted. Before any of its text is printed or written to a page it goes through clean().
"""

import re
import unicodedata

VALUE_LIMIT = 80

# Unicode categories that are escaped: control, format, surrogate, private use, unassigned,
# line separator and paragraph separator. Every space other than U+0020 is escaped as well.
ESCAPED_CATEGORIES = ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")
_DOUBLE_COLON = re.compile(r":(?=:)")


def _is_unsafe(char):
    if char == " ":
        return False
    if char.isspace():
        return True
    return unicodedata.category(char) in ESCAPED_CATEGORIES


def _escape(char):
    code = ord(char)
    if code < 0x100:
        return "\\x%02x" % code
    if code < 0x10000:
        return "\\u%04x" % code
    return "\\U%08x" % code


def clean(value, limit=VALUE_LIMIT):
    """Return value as plain visible text.

    Every character in ESCAPED_CATEGORIES and every space other than U+0020 becomes \\xNN, \\uNNNN
    or \\UNNNNNNNN. The text is cut to `limit` characters with "..." (no cut when limit is None).
    A double colon becomes ": :" so that no echoed text can look like a workflow command.
    """
    text = value if isinstance(value, str) else str(value)
    cut = limit is not None and len(text) > limit
    if cut:
        text = text[:limit]
    if not text.isprintable():
        text = "".join(_escape(ch) if _is_unsafe(ch) else ch for ch in text)
    text = _DOUBLE_COLON.sub(": ", text)
    return text + "..." if cut else text
