"""Tests for the static site builder (site/build.py)."""

import copy
import html
import importlib.util
import json
import shutil
import sys
from html.parser import HTMLParser
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentgates import cli  # noqa: E402

_spec = importlib.util.spec_from_file_location("site_build", ROOT / "site" / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

_pspec = importlib.util.spec_from_file_location("privacy_scan_site", ROOT / "tools" / "privacy_scan.py")
privacy_scan = importlib.util.module_from_spec(_pspec)
_pspec.loader.exec_module(privacy_scan)

TEST_OUT = ROOT / "site" / "_test_out"
VOID = {"meta", "link", "br", "hr", "img", "input"}


def gates():
    out = []
    for _, data, error in cli.load_gate_files(ROOT):
        assert error is None
        out.append(data)
    return sorted(out, key=lambda g: g["id"])


GATES = gates()
GATE_IDS = [g["id"] for g in GATES]


class Page(HTMLParser):
    """Collects what the tests need and records any unbalanced tag."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.stack = []
        self.errors = []
        self.h1 = 0
        self.title = ""
        self.in_title = False
        self.links = []          # (attribute, value)
        self.on_attrs = []
        self.ids = set()
        self.text = []
        self.diff_rows = []      # one list of td texts per diff row
        self._in_diff = 0
        self._row = None
        self._cell = None
        self.has_script = False

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        for name, value in attrs.items():
            if name.startswith("on"):
                self.on_attrs.append(name)
            if name in ("href", "src") and value is not None:
                self.links.append((name, value))
            if name == "id":
                self.ids.add(value)
        if tag == "script":
            self.has_script = True
        if tag == "h1":
            self.h1 += 1
        if tag == "title":
            self.in_title = True
        if tag in VOID:
            return
        self.stack.append(tag)
        if tag == "table" and "diff" in (attrs.get("class") or "").split():
            self._in_diff = len(self.stack)
        if self._in_diff and tag == "tr":
            self._row = []
        if self._in_diff and tag == "td":
            self._cell = []

    def handle_endtag(self, tag):
        if tag in VOID:
            return
        if not self.stack or self.stack[-1] != tag:
            self.errors.append("unexpected </" + tag + "> with " + str(self.stack[-3:]))
            return
        if tag == "title":
            self.in_title = False
        if tag == "td" and self._cell is not None and self._row is not None:
            self._row.append("".join(self._cell))
            self._cell = None
        if tag == "tr" and self._row is not None:
            self.diff_rows.append(self._row)
            self._row = None
        if tag == "table" and self._in_diff == len(self.stack):
            self._in_diff = 0
        self.stack.pop()

    def handle_data(self, data):
        if self.in_title:
            self.title += data
        self.text.append(data)
        if self._cell is not None:
            self._cell.append(data)

    def close(self):
        super().close()
        if self.stack:
            self.errors.append("unclosed: " + str(self.stack))


def parse(path):
    parser = Page()
    parser.feed(Path(path).read_text(encoding="utf-8"))
    parser.close()
    return parser


def tree(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes() for p in sorted(Path(folder).rglob("*")) if p.is_file()}


@pytest.fixture(scope="module")
def out():
    if TEST_OUT.exists():
        shutil.rmtree(TEST_OUT)
    try:
        count = build.build_site(ROOT, TEST_OUT)
        assert count == len(tree(TEST_OUT))
        yield TEST_OUT
    finally:
        shutil.rmtree(TEST_OUT, ignore_errors=True)


def html_files(folder):
    return sorted(Path(folder).rglob("*.html"))


# ---------------------------------------------------------------------------

def test_build_writes_every_expected_file(out):
    for name in ("index.html", "evidence.html", "about.html", "law.html", "style.css", "gates.json", "llms.txt"):
        assert (out / name).is_file(), name
    for gate_id in GATE_IDS:
        assert (out / "gates" / (gate_id + ".html")).is_file(), gate_id
    assert len(html_files(out)) == 5 + len(GATE_IDS)


def test_sitemap_lists_exactly_the_built_pages_and_robots_points_to_it(out):
    import xml.etree.ElementTree as ET
    base = "https://homayoun-safarpour.github.io/agent-assurance-gates/"
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    root = ET.parse(out / "sitemap.xml").getroot()
    locs = [u.find("s:loc", ns).text for u in root.findall("s:url", ns)]
    expected = [base if p.relative_to(out).as_posix() == "index.html" else base + p.relative_to(out).as_posix()
                for p in html_files(out)]
    assert sorted(locs) == sorted(expected)
    assert len(locs) == len(set(locs)) == 5 + len(GATE_IDS)
    assert base + "drop-in/index.html" in locs
    newest = max(g["review"]["last_reviewed"] for g in GATES)
    assert [u.find("s:lastmod", ns).text for u in root.findall("s:url", ns)] == [newest] * len(locs)
    robots = (out / "robots.txt").read_text(encoding="utf-8")
    assert robots == "User-agent: *\nAllow: /\nSitemap: " + base + "sitemap.xml\n"


def test_the_build_is_reproducible(out):
    second = ROOT / "site" / "_test_out_again"
    try:
        build.build_site(ROOT, second)
        assert tree(second) == tree(out)
    finally:
        shutil.rmtree(second, ignore_errors=True)


def test_build_refuses_a_folder_outside_the_repository():
    with pytest.raises(ValueError):
        build.build_site(ROOT, ROOT)
    with pytest.raises(ValueError):
        build.build_site(ROOT, ROOT.parent / "elsewhere")


def test_every_internal_link_resolves_and_nothing_points_outside(out):
    allowed = {value for g in GATES for s in g["sources"] for value in s.values()
               if isinstance(value, str) and value.startswith("http")}
    for path in html_files(out):
        page = parse(path)
        for attribute, value in page.links:
            if value.startswith("http") or value.startswith("//"):
                assert value in allowed, (path.name, value)
                continue
            target, _, fragment = value.partition("#")
            file = path if target == "" else (path.parent / target)
            assert file.resolve().is_file(), (path.name, attribute, value)
            if fragment and file.suffix == ".html":
                assert fragment in parse(file).ids, (path.name, value)


def test_no_script_no_event_attributes_no_external_css(out):
    for path in html_files(out):
        raw = path.read_text(encoding="utf-8").lower()
        assert "<script" not in raw, path.name
        page = parse(path)
        assert not page.has_script and not page.on_attrs, path.name
    css = (out / "style.css").read_text(encoding="utf-8")
    assert "@import" not in css and "url(" not in css and "http" not in css


def test_css_has_dark_mode_and_no_sideways_scroll_rules(out):
    css = (out / "style.css").read_text(encoding="utf-8")
    assert "prefers-color-scheme: dark" in css
    assert "overflow-x: auto" in css
    assert "system-ui" in css


@pytest.mark.parametrize("gate", GATES, ids=GATE_IDS)
def test_gate_page_has_question_limits_and_unchecked_labels(out, gate):
    page = parse(out / "gates" / (gate["id"] + ".html"))
    text = " ".join(page.text)
    assert gate["question"] in text
    assert gate["id"] in text and gate["title"] in text
    for limit in gate["check"]["limits"]:
        assert limit in text
    assert gate["check"]["summary"] in text
    assert gate["why"] in text
    raw = (out / "gates" / (gate["id"] + ".html")).read_text(encoding="utf-8")
    labels = raw.count('<span class="badge badge-warn">' + build.NOT_CHECKED + "</span>")
    assert labels == sum(1 for s in gate["sources"] if not s["checked"])
    assert raw.count('<span class="badge badge-ok">') == sum(1 for s in gate["sources"] if s["checked"])
    for source in gate["sources"]:
        if source["checked"]:
            assert "Compared with the official text on " + source["checked_on"] + "; one reading, not a legal review." in text
            assert build.RELATIONS[source["relation"]] in text
            for url in source["checked_against"]:
                assert url in text
        if source.get("note"):
            assert source["note"] in text
    for source in gate["sources"]:
        assert source["ref"] in text
    for change in gate["changes"]:
        assert change["note"] in text


def test_a_checked_source_gets_the_checked_label_and_an_unchecked_one_does_not():
    gate = copy.deepcopy([g for g in GATES if g["id"] == "ACC-04"][0])
    gate["sources"][1]["checked"] = False  # one checked source and one that is not
    example = build.load_example(ROOT, gate, {})
    warn = '<span class="badge badge-warn">' + build.NOT_CHECKED + "</span>"
    ok = '<span class="badge badge-ok">Compared with the official text on '
    text = build.render_gate_page(gate, example, None, None)
    assert text.count(warn) == 1 and text.count(ok) == 1
    # An unchecked source never shows the checked label, even if it carries the check fields.
    gate["sources"][0]["checked"] = False
    text = build.render_gate_page(gate, example, None, None)
    assert text.count(warn) == 2 and ok not in text
    for source in gate["sources"]:
        source.update(checked=True, relation="direct", checked_on="2026-12-01",
                      checked_by="x", checked_against=["https://example.org/a"])
    text = build.render_gate_page(gate, example, None, None)
    assert warn not in text and text.count(ok) == 2
    assert "the text supports this gate directly" in text
    assert "<a href=\"https://example.org/a\"" not in text and "https://example.org/a" in text


def test_the_law_page_renders_every_entry_and_says_it_is_not_legal_advice(out):
    entries = json.loads((ROOT / "law" / "dates.json").read_text(encoding="utf-8"))
    assert len(entries) == 3
    page = parse(out / "law.html")
    text = " ".join(page.text)
    for entry in entries:
        for key in ("topic", "date", "source_url", "checked_on", "checked_by"):
            assert entry[key] in text, (key, entry[key])
    assert "not legal advice" in text and "can move" in text and "last checked" in text
    assert page.h1 == 1
    for path in html_files(out):
        assert 'href="' + ("../" if path.parent != out else "") + 'law.html"' in path.read_text(encoding="utf-8")


def test_every_page_is_balanced_with_one_h1_and_a_title(out):
    for path in html_files(out):
        page = parse(path)
        assert page.errors == [], (path.name, page.errors)
        assert page.h1 == 1, path.name
        assert page.title.strip(), path.name
        raw = path.read_text(encoding="utf-8")
        assert '<html lang="en">' in raw
        assert 'name="viewport"' in raw
        assert "Draft. Some sources not yet checked." in raw
        assert "Agent assurance gates" in raw
        for label in ("Gates", "Evidence", "About"):
            assert ">" + label + "</a>" in raw


PLANTED = {
    "REC-01": '"call_id": "call-1", "status": "ok"',
    "OVR-01": '"by": "agent"',
    "TOOL-01": "include_internal",
    "ACC-01": '"date": "2026-11-10"',
    "TRA-01": "ai_disclosure",
    "INC-01": '"type": "incident"',
    "REC-02": '"system_version": "1.3.9"',
    "REC-03": '"retention_days": 90',
    "REC-04": '"note": "[redacted]"',
    "OVR-02": "call-5",
    "OVR-03": "2026-12-01T11:00:08Z",
    "OVR-04": "436ac615e7b572b7d1f0e77d8024ce4d925423e6846fcaa1ea9d225824e6c785",
    "TOOL-02": '"max_tool_calls": 3',
    "TOOL-03": '"id": "call-1a"',
    "TOOL-04": '"amount": 150.0',
    "ACC-02": '"held_out": false',
    "ACC-03": '"result": 0.80',
    "ACC-04": '"result": 0.85',
    "TRA-02": '"marked": false',
    "TRA-03": '"type": "handoff"',
    "TRA-04": "intended_purpose",
    "INC-02": '"type": "report"',
    "INC-03": '"last_change": "2026-11-25"',
    "INC-04": '"review_every_days": 365',
}
# The planted change is the session_start line itself for REC-02, and it needs 6 added lines for TOOL-03.
SESSION_START_IS_PLANTED = {"REC-02"}
MOST_ROWS = {"TOOL-03": 6}


@pytest.mark.parametrize("gate_id", GATE_IDS)
def test_diff_table_shows_the_planted_line_and_no_identical_lines(out, gate_id):
    page = parse(out / "gates" / (gate_id + ".html"))
    rows = [r for r in page.diff_rows if len(r) == 4]
    assert rows, gate_id
    joined = html.unescape(" ".join(" ".join(r) for r in rows))
    assert PLANTED[gate_id] in joined
    if gate_id not in SESSION_START_IS_PLANTED:
        assert '"type": "session_start"' not in joined
    for r in rows:
        good, bad = r[1], r[3]
        assert not (good == bad and good != "(no line)"), (gate_id, good)
    assert len(rows) <= MOST_ROWS.get(gate_id, 3), (gate_id, len(rows))


def test_the_bad_example_why_text_and_real_output_are_on_the_page(out):
    for gate in GATES:
        page = parse(out / "gates" / (gate["id"] + ".html"))
        text = " ".join(page.text)
        why = (ROOT / gate["examples"]["bad"] / "WHY.txt").read_text(encoding="utf-8").strip()
        assert why in text
        assert "FAIL  " + gate["id"] + "  " in text


def test_about_page_has_the_disclaimers_and_no_owner_box(out):
    page = parse(out / "about.html")
    text = " ".join(page.text)
    for needed in ("This is guidance.", "It is not legal advice.", "It is not an official source.",
                   "Status: draft.", "Licence: MIT."):
        assert needed in text
    assert "owner" not in " ".join(page.text).lower()


def test_index_lists_every_gate_three_ways_and_links_the_files(out):
    page = parse(out / "index.html")
    hrefs = [v for _, v in page.links]
    for gate_id in GATE_IDS:
        assert hrefs.count("gates/" + gate_id + ".html") >= 3, gate_id
    for needed in ("gates.json", "llms.txt", "evidence.html", "about.html"):
        assert needed in hrefs
    text = " ".join(page.text)
    assert build.RULE in text
    assert "By group" in text and "By source" in text and "By evidence needed" in text


def test_evidence_page_is_the_rendered_document(out):
    page = parse(out / "evidence.html")
    text = " ".join(page.text)
    assert "Evidence format" in text and "Required fields by event type" in text
    assert page.h1 == 1


def test_drop_in_page_is_the_rendered_readme_and_links_the_general_file(out):
    page = parse(out / "drop-in" / "index.html")
    text = " ".join(page.text)
    assert page.h1 == 1 and "Use it in three steps" in text and "Contribute a new kind" in text
    hrefs = [v for _, v in page.links]
    assert "AGENT_GATES.md" in hrefs
    for kind in ("support-agent", "coding-agent", "data-analysis-agent", "ecommerce-agent", "research-agent", "mcp-agent"):
        assert "kinds/" + kind + "/AGENT_GATES.md" in hrefs
        assert (out / "drop-in" / "kinds" / kind / "AGENT_GATES.md").is_file()
    assert (out / "drop-in" / "AGENT_GATES.md").read_bytes() == (ROOT / "drop-in" / "AGENT_GATES.md").read_bytes()
    assert not (out / "drop-in" / "README.md").exists()


def test_index_links_the_drop_in_page_and_the_general_file(out):
    hrefs = [v for _, v in parse(out / "index.html").links]
    assert "drop-in/index.html" in hrefs and "drop-in/AGENT_GATES.md" in hrefs


def test_markdown_renderer_handles_the_basics_and_escapes_the_rest():
    md = ("# Title\n\nA **bold** word and `code <b>` and [rel](other.html) and [bad](javascript:alert(1)).\n\n"
          "- one\n- two\n\n| A | B |\n| --- | --- |\n| 1 | `x` |\n\n```\n<script>alert(1)</script>\n```\n\n<script>x</script>\n")
    out_html = build.md_to_html(md)
    assert "<h1" in out_html and "<strong>bold</strong>" in out_html
    assert "<code>code &lt;b&gt;</code>" in out_html
    assert '<a href="other.html">rel</a>' in out_html
    assert 'href="javascript' not in out_html
    assert "<li>one</li>" in out_html and "<th scope=\"col\">A</th>" in out_html
    assert "<script" not in out_html
    assert "&lt;script&gt;" in out_html


def test_privacy_scan_passes_on_the_built_site(out):
    assert privacy_scan.scan_repo(out) == []


def test_committed_site_equals_a_fresh_build(out):
    committed = tree(ROOT / "site" / "out")
    assert committed, "site/out has not been built"
    assert committed == tree(out)


def test_site_text_comes_from_the_gate_files_only():
    # Changing a question in memory changes the page: nothing is written by hand twice.
    gate = copy.deepcopy(GATES[0])
    gate["question"] = "Is this a planted question?"
    example = build.load_example(ROOT, gate, {})
    assert "Is this a planted question?" in build.render_gate_page(gate, example, None, None)
