"""Build the static site from the gate files. Standard library only.

    python -B -m agentgates site

All gate text comes from gates/*.json. The site is written to site/out, and
only that folder is deleted and rewritten. There is no JavaScript and there
are no requests to other sites. Links are relative.
"""

import difflib
import html
import json
import re
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentgates import checks, cli, validate  # noqa: E402
from agentgates.textsafe import clean  # noqa: E402

SITE_NAME = "Agent assurance gates"
DISCLAIMER = "This is guidance, not legal advice and not an official source."
FOOTER_STATUS = "Draft. Some sources not yet checked."
NOT_CHECKED = "Not yet checked against the official text."
RELATIONS = {
    "direct": "the text supports this gate directly",
    "indirect": "the text supports this gate only indirectly",
    "project-policy": "this gate is the project's own rule, stricter than or beside the text",
    "none": "no legal source is claimed",
}
RULE = "No gate without a runnable check and a planted failure."
LICENCE = "Licence: MIT."
SITE_URL = "https://homayoun-safarpour.github.io/agent-assurance-gates/"
# The text files of drop-in/ that are copied to the site, so that the links on the drop-in page work.
DROP_IN_SUFFIXES = (".md", ".json", ".jsonl", ".txt")


def esc(text):
    return html.escape(str(text), quote=True)


# ------------------------------------------------------------------ redaction

STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"')
PRIVATE_KEY_BLOCK = re.compile("-" * 5 + "BEGIN[A-Z ]{0,40}PRIVATE KEY" + "-" * 5)


def redact_text(text):
    """Replace every JSON string value that matches a REC-04 pattern with "[redacted]".

    Spacing and everything else stay as they are, so two lines can still be compared.
    Text outside string values is also cleaned: any other match is replaced too.
    """
    def one(match):
        try:
            value = json.loads(match.group(0))
        except ValueError:
            return match.group(0)
        return '"[redacted]"' if checks._secret_names(value) else match.group(0)

    text = STRING_LITERAL.sub(one, text)
    for _, pattern in checks.SECRET_PATTERNS:
        text = pattern.sub("[redacted]", text)
    return PRIVATE_KEY_BLOCK.sub("[redacted]", text)


# ------------------------------------------------------------------ style

CSS = """\
:root {
  color-scheme: light dark;
  --bg: #ffffff;
  --fg: #1c1f24;
  --muted: #565d68;
  --line: #d5d9df;
  --panel: #f4f6f8;
  --link: #0b5cad;
  --warn-bg: #fff3d6;
  --warn-fg: #5c3d00;
  --ok-bg: #dff3e4;
  --ok-fg: #0f4a22;
  --bad-bg: #fde4e4;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #14171b;
    --fg: #e6e8eb;
    --muted: #a3aab4;
    --line: #333a43;
    --panel: #1d2127;
    --link: #7db6f2;
    --warn-bg: #4a3a12;
    --warn-fg: #ffe2a0;
    --ok-bg: #173a22;
    --ok-fg: #b8ecc8;
    --bad-bg: #4a1f1f;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--fg);
  font-family: system-ui, -apple-system, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
  line-height: 1.55;
  overflow-wrap: anywhere;
}
.wrap { max-width: 48rem; margin: 0 auto; padding: 0 1rem; }
.site-header { border-bottom: 1px solid var(--line); background: var(--panel); }
.site-header .wrap { display: flex; flex-wrap: wrap; align-items: baseline; justify-content: space-between; gap: 0.5rem 1.5rem; padding-top: 0.75rem; padding-bottom: 0.75rem; }
.site-name { font-weight: 700; color: var(--fg); text-decoration: none; }
nav a { margin-right: 1rem; }
nav a:last-child { margin-right: 0; }
a { color: var(--link); }
main { padding-top: 1.5rem; padding-bottom: 2rem; }
h1 { font-size: 1.6rem; line-height: 1.25; margin: 0.5rem 0 1rem; }
h2 { font-size: 1.25rem; margin: 2rem 0 0.5rem; border-bottom: 1px solid var(--line); padding-bottom: 0.25rem; }
h3 { font-size: 1.05rem; margin: 1.25rem 0 0.4rem; }
.meta { color: var(--muted); font-size: 0.9rem; margin: 0; }
.gate-title { color: var(--muted); margin-top: -0.5rem; }
.rule { font-size: 1.1rem; padding: 0.75rem 1rem; background: var(--panel); border-left: 4px solid var(--link); }
code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.875rem; }
code { background: var(--panel); padding: 0.05rem 0.25rem; border-radius: 3px; }
pre { background: var(--panel); border: 1px solid var(--line); padding: 0.75rem; overflow-x: auto; border-radius: 4px; overflow-wrap: normal; }
pre code { background: none; padding: 0; }
.table-wrap { overflow-x: auto; margin: 0.75rem 0; border: 1px solid var(--line); }
table { border-collapse: collapse; width: 100%; font-size: 0.9rem; }
th, td { border-bottom: 1px solid var(--line); padding: 0.4rem 0.6rem; text-align: left; vertical-align: top; }
th { background: var(--panel); }
caption { text-align: left; padding: 0.4rem 0.6rem; color: var(--muted); }
table.diff td code { white-space: pre; background: none; }
table.diff td { min-width: 12rem; }
table.diff td.ln { min-width: 0; color: var(--muted); text-align: right; }
table.diff td.gap { color: var(--muted); font-style: italic; }
.badge { display: inline-block; font-size: 0.8rem; padding: 0.05rem 0.5rem; border-radius: 999px; }
.badge-warn { background: var(--warn-bg); color: var(--warn-fg); }
.badge-ok { background: var(--ok-bg); color: var(--ok-fg); }
.why { background: var(--bad-bg); padding: 0.5rem 0.75rem; border-radius: 4px; }
.pager { display: flex; justify-content: space-between; gap: 1rem; margin-top: 2rem; border-top: 1px solid var(--line); padding-top: 1rem; }
.site-footer { border-top: 1px solid var(--line); background: var(--panel); color: var(--muted); font-size: 0.9rem; }
.site-footer .wrap { padding-top: 1rem; padding-bottom: 1rem; }
.site-footer p { margin: 0.2rem 0; }
ul.plain { list-style: none; padding-left: 0; }
ul.plain li { margin: 0.25rem 0; }
"""


# ------------------------------------------------------------------ layout

def page(title, body, depth):
    """Wrap a page body in the shared header and footer. depth is 0 or 1."""
    up = "../" * depth
    full_title = SITE_NAME if title == SITE_NAME else title + " | " + SITE_NAME
    return (
        "<!doctype html>\n"
        '<html lang="en">\n'
        "<head>\n"
        '<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'self'; "
        "img-src 'self'; base-uri 'none'; form-action 'none'\">\n"
        '<meta name="referrer" content="no-referrer">\n'
        "<title>" + esc(full_title) + "</title>\n"
        '<link rel="stylesheet" href="' + up + 'style.css">\n'
        "</head>\n"
        "<body>\n"
        '<header class="site-header"><div class="wrap">'
        '<a class="site-name" href="' + up + 'index.html">' + esc(SITE_NAME) + "</a>"
        '<nav aria-label="Main">'
        '<a href="' + up + 'index.html#gates">Gates</a>'
        '<a href="' + up + 'evidence.html">Evidence</a>'
        '<a href="' + up + 'law.html">Law dates</a>'
        '<a href="' + up + 'about.html">About</a>'
        "</nav></div></header>\n"
        '<main class="wrap">\n' + body + "\n</main>\n"
        '<footer class="site-footer"><div class="wrap">'
        "<p>" + esc(DISCLAIMER) + "</p>"
        "<p>" + esc(FOOTER_STATUS) + "</p>"
        "</div></footer>\n"
        "</body>\n"
        "</html>\n"
    )


def ul(items, css=""):
    cls = ' class="' + css + '"' if css else ""
    return "<ul" + cls + ">\n" + "\n".join("<li>" + item + "</li>" for item in items) + "\n</ul>"


# ------------------------------------------------------------------ markdown

def _inline(text):
    parts = text.split("`")
    out = []
    for index, part in enumerate(parts):
        if index % 2 == 1 and index != len(parts) - 1:
            out.append("<code>" + esc(part) + "</code>")
            continue
        if index % 2 == 1:
            part = "`" + part  # an unclosed backtick is plain text
        escaped = esc(part)
        escaped = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", escaped)
        escaped = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", _link, escaped)
        out.append(escaped)
    return "".join(out)


def _link(match):
    label, target = match.group(1), match.group(2)
    plain = html.unescape(target)
    # Only relative links become links. Anything with a scheme is shown as text.
    if re.match(r"^[A-Za-z][A-Za-z0-9+.-]*:", plain) or plain.startswith("//"):
        return label
    return '<a href="' + target + '">' + label + "</a>"


def _slug(text, used):
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-") or "section"
    slug, count = base, 2
    while slug in used:
        slug = base + "-" + str(count)
        count += 1
    used.add(slug)
    return slug


def _cells(row):
    row = row.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|"):
        row = row[:-1]
    return [cell.strip() for cell in row.split("|")]


def _table(rows):
    separator = re.compile(r"^\|?[\s:|-]+\|?$")
    header = None
    body = []
    for index, row in enumerate(rows):
        if index == 1 and separator.match(row):
            continue
        if index == 0:
            header = _cells(row)
        else:
            body.append(_cells(row))
    out = ['<div class="table-wrap"><table>']
    if header:
        out.append("<thead><tr>" + "".join('<th scope="col">' + _inline(c) + "</th>" for c in header) + "</tr></thead>")
    out.append("<tbody>")
    for cells in body:
        out.append("<tr>" + "".join("<td>" + _inline(c) + "</td>" for c in cells) + "</tr>")
    out.append("</tbody></table></div>")
    return "\n".join(out)


LIST_RE = re.compile(r"^\s*(?:[-*]|[0-9]+\.)\s+(.*)$")


def md_to_html(text):
    """A small Markdown renderer: headings, paragraphs, lists, tables, code blocks,
    inline code, bold and relative links. Everything else is escaped."""
    lines = text.split("\n")
    out = []
    used = set()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip():
            i += 1
            continue
        if line.startswith("```"):
            i += 1
            buf = []
            while i < len(lines) and not lines[i].startswith("```"):
                buf.append(lines[i])
                i += 1
            i += 1
            out.append("<pre><code>" + esc("\n".join(buf)) + "</code></pre>")
            continue
        heading = re.match(r"^(#{1,6})\s+(.*)$", line)
        if heading:
            level = len(heading.group(1))
            label = heading.group(2).strip()
            out.append("<h%d id=\"%s\">%s</h%d>" % (level, _slug(label, used), _inline(label), level))
            i += 1
            continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            out.append(_table(rows))
            continue
        if LIST_RE.match(line):
            ordered = bool(re.match(r"^\s*[0-9]+\.", line))
            items = []
            while i < len(lines) and LIST_RE.match(lines[i]):
                items.append(_inline(LIST_RE.match(lines[i]).group(1)))
                i += 1
            tag = "ol" if ordered else "ul"
            out.append("<" + tag + ">\n" + "\n".join("<li>" + item + "</li>" for item in items) + "\n</" + tag + ">")
            continue
        para = []
        while (i < len(lines) and lines[i].strip() and not lines[i].startswith("```")
               and not lines[i].startswith("|") and not LIST_RE.match(lines[i])
               and not re.match(r"^#{1,6}\s", lines[i])):
            para.append(lines[i].strip())
            i += 1
        out.append("<p>" + _inline(" ".join(para)) + "</p>")
    return "\n".join(out)


# ------------------------------------------------------------------ examples

def _read_lines(path):
    text = Path(path).read_text(encoding="utf-8")
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    return lines


def _key(name, line):
    # The seq number is ignored, so removing a line does not mark every later line as different.
    if name.endswith(".jsonl"):
        return re.sub(r'"seq": [0-9]+, ', "", line)
    return line


def show_line(line):
    """A line of evidence for a page: every string value is cut to 120 characters, and control characters are escaped."""
    def cut(match):
        text = match.group(0)
        return '"' + clean(text[1:-1], 120) + '"'
    return clean(STRING_LITERAL.sub(cut, line), None)


def diff_table(name, good_path, bad_path):
    good = _read_lines(good_path)
    bad = _read_lines(bad_path)
    matcher = difflib.SequenceMatcher(
        None, [_key(name, x) for x in good], [_key(name, x) for x in bad], autojunk=False)
    rows = []
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        for k in range(max(i2 - i1, j2 - j1)):
            cells = []
            for lines, start, stop, base in ((good, i1, i2, i1), (bad, j1, j2, j1)):
                if k < stop - start:
                    cells.append('<td class="ln">' + str(base + k + 1) + "</td><td><code>" + esc(show_line(redact_text(lines[base + k]))) + "</code></td>")
                else:
                    cells.append('<td class="ln"></td><td class="gap">(no line)</td>')
            rows.append("<tr>" + "".join(cells) + "</tr>")
    if not rows:
        return "<p><code>" + esc(name) + "</code> is the same in the good and the bad example.</p>"
    return (
        '<div class="table-wrap"><table class="diff">'
        "<caption><code>" + esc(name) + "</code>: only the lines that differ</caption>"
        "<thead><tr>"
        '<th scope="col">Good line</th><th scope="col">Good example</th>'
        '<th scope="col">Bad line</th><th scope="col">Bad example</th>'
        "</tr></thead>\n<tbody>\n" + "\n".join(rows) + "\n</tbody></table></div>"
    )


def gate_titles(root):
    titles = {}
    for _, data, error in cli.load_gate_files(root):
        if error is None and isinstance(data, dict):
            titles[data.get("id")] = data.get("title", "")
    return titles


def load_example(root, gate, titles=None):
    """Everything a gate page needs from the example folders, including the real check output."""
    root = Path(root)
    good = root / gate["examples"]["good"]
    bad = root / gate["examples"]["bad"]
    tables = "\n".join(diff_table(name, good / name, bad / name) for name in ("trace.jsonl", "manifest.json"))
    why_path = bad / "WHY.txt"
    why = redact_text(why_path.read_text(encoding="utf-8").strip()) if why_path.is_file() else ""
    evidence = checks.read_evidence(str(bad / "trace.jsonl"), str(bad / "manifest.json"))
    results = checks.run_all(evidence)
    output = redact_text("\n".join(cli.format_results(results, titles or {})))
    return {"tables": tables, "why": why, "output": output,
            "good": gate["examples"]["good"], "bad": gate["examples"]["bad"]}


# ------------------------------------------------------------------ pages

def render_gate_page(gate, example, prev_gate, next_gate):
    parts = []
    parts.append('<p class="meta"><strong>' + esc(gate["id"]) + "</strong> &middot; group: " + esc(gate["group"]) +
                 " &middot; status: " + esc(gate["status"]) + " &middot; version " + esc(gate["version"]) + "</p>")
    parts.append("<h1>" + esc(gate["question"]) + "</h1>")
    parts.append('<p class="gate-title">' + esc(gate["title"]) + "</p>")

    parts.append("<h2>Why it is asked</h2>\n<p>" + esc(gate["why"]) + "</p>")

    needs = [("<code>" + esc(n) + "</code>") for n in gate["evidence"]["needs"]]
    parts.append("<h2>Evidence needed</h2>\n" + ul(needs) + "\n<p>" + esc(gate["evidence"]["description"]) + "</p>")

    parts.append("<h2>What the check does</h2>\n<p>" + esc(gate["check"]["summary"]) + "</p>")
    parts.append("<h3>Limits</h3>\n" + ul([esc(x) for x in gate["check"]["limits"]]))

    parts.append("<h2>Examples</h2>\n<p>Good example: <code>" + esc(example["good"]) +
                 "</code>. Bad example: <code>" + esc(example["bad"]) + "</code>.</p>")
    if example["why"]:
        parts.append("<h3>What was planted</h3>\n<p class=\"why\">" + esc(example["why"]) + "</p>")
    parts.append("<h3>Lines that differ</h3>\n<p>The seq number is ignored when lines are compared.</p>\n" + example["tables"])
    parts.append("<h3>Result of the check on the bad example</h3>\n<pre class=\"output\"><code>" +
                 esc(example["output"]) + "</code></pre>")

    sources = []
    for src in gate["sources"]:
        if src["checked"]:
            badge = ('<span class="badge badge-ok">Compared with the official text on ' + esc(src.get("checked_on", "")) +
                     "; one reading, not a legal review. Link: " +
                     esc(RELATIONS.get(src.get("relation"), "not stated")) + ".</span>")
        else:
            badge = '<span class="badge badge-warn">' + esc(NOT_CHECKED) + "</span>"
        extra = ""
        if src.get("note"):
            extra += "<br>" + esc(src["note"])
        if src["checked"] and src.get("checked_against"):
            extra += "<br><small>Checked against: " + ", ".join(
                "<code>" + esc(u) + "</code>" for u in src["checked_against"]) + "</small>"
        sources.append(esc(src["ref"]) + "<br><small>kind: <code>" + esc(src["kind"]) + "</code>; applies to: " +
                       esc(src["applies_to"]) + "</small><br>" + badge + extra)
    parts.append("<h2>Sources</h2>\n" + ul(sources))

    review = gate["review"]
    parts.append("<h2>Review</h2>\n<p>Last reviewed: " + esc(review["last_reviewed"]) + ". " + esc(review["note"]) + "</p>")

    changes = gate.get("changes") or []
    if changes:
        items = ["<strong>Version " + esc(c["version"]) + "</strong>, " + esc(c["date"]) + ": " + esc(c["note"])
                 for c in changes]
        parts.append("<h2>Change log</h2>\n" + ul(items))
    else:
        parts.append("<h2>Change log</h2>\n<p>No changes recorded.</p>")

    prev_link = ('<a href="' + esc(prev_gate["id"]) + '.html">Previous: ' + esc(prev_gate["id"]) + "</a>"
                 if prev_gate else "<span></span>")
    next_link = ('<a href="' + esc(next_gate["id"]) + '.html">Next: ' + esc(next_gate["id"]) + "</a>"
                 if next_gate else "<span></span>")
    parts.append('<nav class="pager" aria-label="Other gates">' + prev_link + next_link + "</nav>")
    return page(gate["id"] + ": " + gate["title"], "\n".join(parts), 1)


def _gate_link(gate, depth_prefix="gates/"):
    return '<a href="' + depth_prefix + esc(gate["id"]) + '.html">' + esc(gate["id"]) + "</a>: " + esc(gate["title"])


def render_index(gates, schema):
    props = schema["properties"]
    groups = props["group"]["enum"]
    kinds = props["sources"]["items"]["properties"]["kind"]["enum"]
    needs = props["evidence"]["properties"]["needs"]["items"]["enum"]

    parts = ["<h1>" + esc(SITE_NAME) + "</h1>",
             "<p>A set of checks, each with a plain question, that a team shipping a tool-using AI agent "
             "can run against a record of one agent run.</p>",
             '<p class="rule"><strong>' + esc(RULE) + "</strong></p>",
             '<h2 id="gates">The gates</h2>',
             "<h3>By group</h3>"]
    for group in groups:
        members = [g for g in gates if g["group"] == group]
        if members:
            parts.append("<h4>" + esc(group.replace("-", " ").capitalize()) + "</h4>\n" +
                         ul([_gate_link(g) for g in members], "plain"))

    parts.append("<h3>By source</h3>")
    for kind in kinds:
        refs = {}
        for g in gates:
            for src in g["sources"]:
                if src["kind"] == kind:
                    refs.setdefault(src["ref"], []).append(g)
        if refs:
            items = []
            for ref in sorted(refs):
                links = ", ".join('<a href="gates/' + esc(g["id"]) + '.html">' + esc(g["id"]) + "</a>" for g in refs[ref])
                items.append(esc(ref) + ": " + links)
            parts.append("<h4><code>" + esc(kind) + "</code></h4>\n" + ul(items, "plain"))

    parts.append("<h3>By evidence needed</h3>")
    for need in needs:
        members = [g for g in gates if need in g["evidence"]["needs"]]
        if members:
            parts.append("<h4><code>" + esc(need) + "</code></h4>\n" + ul([_gate_link(g) for g in members], "plain"))

    parts.append("<h2>How to run the checks</h2>\n"
                 "<pre><code>python -m agentgates validate\n"
                 "python -m agentgates check --trace examples/good/trace.jsonl --manifest examples/good/manifest.json\n"
                 "python -m agentgates build</code></pre>")
    parts.append("<h2>More</h2>\n" + ul([
        '<a href="gates.json">gates.json</a>: all gates in one file',
        '<a href="llms.txt">llms.txt</a>: a short plain index',
        '<a href="evidence.html">Evidence format</a>',
        '<a href="drop-in/index.html">Drop-in files</a>: one file for your repository that tells your coding agent '
        'what to record and when to stop, and <a href="drop-in/AGENT_GATES.md">the general file</a> itself',
        '<a href="law.html">Law dates</a>',
        '<a href="about.html">About</a>',
    ]))
    return page(SITE_NAME, "\n".join(parts), 0)


def render_evidence(markdown):
    return page("Evidence format", md_to_html(markdown), 0)


def render_drop_in(markdown):
    """The page for drop-in/README.md. Its relative links point to the copies written under drop-in/."""
    return page("Drop-in files", md_to_html(markdown), 1)


def render_law(entries):
    """The page of application dates, built from law/dates.json."""
    latest = max(e["checked_on"] for e in entries)
    rows = []
    for e in entries:
        rows.append("<tr><td>" + esc(e["topic"]) + "</td><td>" + esc(e["date"]) + "</td><td><code>" +
                    esc(e["source_url"]) + "</code></td><td>" + esc(e["checked_on"]) + "</td><td>" +
                    esc(e["checked_by"]) + "</td></tr>")
    table = ('<div class="table-wrap"><table><thead><tr><th scope="col">Topic</th><th scope="col">Date</th>'
             '<th scope="col">Source</th><th scope="col">Checked on</th><th scope="col">Checked by</th></tr></thead>\n'
             "<tbody>\n" + "\n".join(rows) + "\n</tbody></table></div>")
    body = "\n".join([
        "<h1>Law dates</h1>",
        "<p>The dates below are the dates from which some duties of the EU AI Act apply. They can move. "
        "They were last checked on " + esc(latest) + ".</p>",
        "<p>This is not legal advice.</p>",
        table,
    ])
    return page("Law dates", body, 0)


def render_about():
    body = "\n".join([
        "<h1>About</h1>",
        "<h2>What this is</h2>",
        "<p>A vendor-neutral set of gates for teams that ship a tool-using AI agent. A gate is a check that you can "
        "run against a record of one agent run. Each gate has a plain question, the reason it is asked, the evidence "
        "that passes, a machine-run check and a planted bad example that the check must catch.</p>",
        "<h2>What this is not</h2>",
        ul(["It is not a certificate. A pass means the record met the check, nothing more.",
            "It does not see anything that was never written to the record.",
            "It is not a complete list of what a team should do."]),
        "<h2>Disclaimers</h2>",
        ul(["This is guidance.", "It is not legal advice.", "It is not an official source."]),
        "<h2>Status</h2>",
        "<p>Status: draft. Some sources were compared once with the official text, as one reading and not a "
        "legal review. No lawyer has reviewed them. Each source on a gate page shows whether it was checked.</p>",
        "<h2>Licence</h2>",
        "<p>" + esc(LICENCE) + "</p>",
    ])
    return page("About", body, 0)


# ------------------------------------------------------------------ build

def _write(out_dir, rel, text, written):
    out_root = Path(out_dir).resolve()
    path = (out_root / rel).resolve()
    if "\\" in rel or Path(rel).is_absolute() or out_root not in path.parents:
        raise ValueError("refusing to write outside the output folder: " + clean(rel))
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    written.append(rel)


def render_sitemap(pages, lastmod):
    """sitemap.xml: every page with its absolute URL. index.html is the site root."""
    lines = ['<?xml version="1.0" encoding="UTF-8"?>',
             '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for rel in sorted(pages):
        loc = SITE_URL if rel == "index.html" else SITE_URL + rel
        lines.append("  <url><loc>" + esc(loc) + "</loc><lastmod>" + lastmod + "</lastmod></url>")
    lines.append("</urlset>")
    return "\n".join(lines) + "\n"


def render_robots():
    return "User-agent: *\nAllow: /\nSitemap: " + SITE_URL + "sitemap.xml\n"


def build_site(root, out_dir):
    """Delete and rewrite out_dir, and return the number of files written."""
    root = Path(root).resolve()
    out_dir = Path(out_dir).resolve()
    if out_dir == root or root not in out_dir.parents:
        raise ValueError("the output folder must be inside the repository")
    gates = []
    for _, data, error in cli.load_gate_files(root):
        if error is not None:
            raise ValueError("a gate file cannot be read; run validate first")
        gates.append(data)
    gates.sort(key=lambda g: g["id"])
    schema = validate.load_schema(root / "schema" / "gate.schema.json")
    titles = {g["id"]: g["title"] for g in gates}

    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True)
    written = []

    _write(out_dir, "style.css", CSS, written)
    _write(out_dir, "index.html", render_index(gates, schema), written)
    _write(out_dir, "evidence.html",
           render_evidence((root / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")), written)
    _write(out_dir, "about.html", render_about(), written)
    with open(root / "law" / "dates.json", "r", encoding="utf-8") as handle:
        law_entries = json.load(handle)
    _write(out_dir, "law.html", render_law(law_entries), written)
    drop_in = root / "drop-in"
    _write(out_dir, "drop-in/index.html", render_drop_in((drop_in / "README.md").read_text(encoding="utf-8")), written)
    for path in sorted(drop_in.rglob("*")):
        rel = path.relative_to(drop_in).as_posix()
        if path.is_file() and path.suffix in DROP_IN_SUFFIXES and rel != "README.md":
            _write(out_dir, "drop-in/" + rel, path.read_text(encoding="utf-8"), written)
    for index, gate in enumerate(gates):
        example = load_example(root, gate, titles)
        prev_gate = gates[index - 1] if index > 0 else None
        next_gate = gates[index + 1] if index + 1 < len(gates) else None
        _write(out_dir, "gates/" + gate["id"] + ".html", render_gate_page(gate, example, prev_gate, next_gate), written)
    # lastmod is the newest review date in the gate files, so the output stays reproducible.
    lastmod = max(g["review"]["last_reviewed"] for g in gates)
    pages = [rel for rel in written if rel.endswith(".html")]
    _write(out_dir, "sitemap.xml", render_sitemap(pages, lastmod), written)
    _write(out_dir, "robots.txt", render_robots(), written)
    bundle, index_text = cli.build_outputs(root)
    _write(out_dir, "gates.json", bundle, written)
    _write(out_dir, "llms.txt", index_text, written)
    return len(written)


if __name__ == "__main__":
    sys.exit(cli.cmd_site(None))
