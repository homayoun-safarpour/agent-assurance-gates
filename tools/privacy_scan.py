"""Scan every file of the repository that decodes as UTF-8 text, whatever its name,
for personal or secret-looking text. Files that do not decode are skipped, and so
are folders named __pycache__ and .pytest_cache, and the .git folder (git metadata,
not repository content).

Exit 1 if anything is found. Findings name the file, the line and the kind,
and never print the matched text.

The patterns below are written so that they do not match their own source
text, so this file is scanned like every other file.
"""

import re
import sys
from pathlib import Path

PATTERNS = [
    ("email address", re.compile(r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}")),
    ("drive path", re.compile(r"(?<![A-Za-z0-9])[A-Za-z]:[\\/]")),
    ("home directory path", re.compile(r"(?:/home/|/Users/|\\Users\\)[A-Za-z0-9_.-]+")),
    ("key-like token", re.compile(r"(?<![A-Za-z0-9])sk-[A-Za-z0-9_-]{20,}")),
    ("key-like token", re.compile(r"ghp_[A-Za-z0-9]{20,}")),
    ("key-like token", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("password assignment", re.compile(r"password *[=:]", re.IGNORECASE)),
    ("private key block", re.compile("-" * 5 + "BEGIN[A-Z ]{0,40}PRIVATE KEY" + "-" * 5)),
]

SKIP_DIRS = {"__pycache__", ".pytest_cache", ".git"}

# The one file that holds a planted password on purpose: the bad example of REC-04.
# The site redacts it, and a scan of the built site has no such exception.
PLANTED = {"examples/bad/REC-04/trace.jsonl"}


def redact(name):
    """Replace anything in a file name that matches a pattern, so a name never leaks a match."""
    for _, pattern in PATTERNS:
        name = pattern.sub("[redacted]", name)
    return name


def scan_text(text, name="<text>"):
    """Return a list of 'name:line: kind' strings. The name is redacted."""
    name = redact(name)
    hits = []
    for number, line in enumerate(text.split("\n"), start=1):
        for kind, pattern in PATTERNS:
            if pattern.search(line):
                hits.append(name + ":" + str(number) + ": " + kind)
    return hits


def scan_repo(root):
    root = Path(root)
    hits = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or SKIP_DIRS & set(path.relative_to(root).parts):
            continue
        if path.relative_to(root).as_posix() in PLANTED:
            continue
        try:
            text = path.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            continue  # not text, whatever its name
        except OSError:
            hits.append(redact(path.relative_to(root).as_posix()) + ":0: file cannot be read")
            continue
        hits.extend(scan_text(text, path.relative_to(root).as_posix()))
    return hits


def main():
    root = Path(__file__).resolve().parent.parent
    hits = scan_repo(root)
    for hit in hits:
        print("FOUND  " + hit)
    if hits:
        print(str(len(hits)) + " finding(s).")
        return 1
    print("OK: no personal or secret-looking text found.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
