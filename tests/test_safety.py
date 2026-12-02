"""Safety tests. Every trace.jsonl and manifest.json is treated as hostile input."""

import copy
import importlib.util
import json
import os
import random
import re
import shutil
import sys
import time
from pathlib import Path

import pytest

from agentgates import checks, cli
from test_gates import evidence, good_events, good_manifest

ROOT = Path(__file__).resolve().parent.parent

_spec = importlib.util.spec_from_file_location("site_build_safety", ROOT / "site" / "build.py")
build = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(build)

_spec2 = importlib.util.spec_from_file_location("privacy_scan_safety", ROOT / "tools" / "privacy_scan.py")
privacy_scan = importlib.util.module_from_spec(_spec2)
_spec2.loader.exec_module(privacy_scan)


@pytest.fixture
def scratch():
    base = ROOT / "tests" / "_scratch_safety"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir()
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


# ------------------------------------------------------------ 1. output injection

HOSTILE = {
    "escape": "x\x1b[2J",
    "newline": "a\n::error::pwn",
    "bidi": "b‮evil",
    "long": "c" * 5000,
    "c1": "d\x9bz​z﻿\r\t\x7f",
}
BAD_CHARS = set(chr(i) for i in range(32)) | set(chr(i) for i in range(127, 160))
BAD_CHARS |= set(chr(i) for i in range(0x200B, 0x2010)) | set(chr(i) for i in range(0x202A, 0x202F))
BAD_CHARS |= set(chr(i) for i in range(0x2066, 0x206A)) | {"﻿"}


def assert_plain(text, allow_newline=True):
    for ch in text:
        if ch == "\n" and allow_newline:
            continue
        assert ch not in BAD_CHARS, "raw control character U+%04X in output" % ord(ch)
    for line in text.split("\n"):
        assert not line.startswith("::"), line[:40]
    assert "::error" not in text
    assert "c" * 200 not in text


def test_clean_replaces_controls_and_bidi_and_caps_and_breaks_colons():
    from agentgates.textsafe import clean
    assert clean("a\x1b[2Jb") == "a\\x1b[2Jb"
    assert clean("a\nb\rc\td") == "a\\x0ab\\x0dc\\x09d"
    assert clean("x\x7fy\x9bz") == "x\\x7fy\\x9bz"
    assert clean("e‮f​g﻿h") == "e\\u202ef\\u200bg\\ufeffh"
    assert "::" not in clean("a::b:::c")
    assert clean("a" * 80) == "a" * 80
    assert clean("a" * 81) == "a" * 80 + "..."
    assert clean(None) == "None"


def messages(results):
    return [f["message"] for r in results for f in r["findings"]]


def string_leaves(value, path=()):
    if isinstance(value, dict):
        for key, child in value.items():
            yield from string_leaves(child, path + (key,))
    elif isinstance(value, list):
        for index, child in enumerate(value):
            yield from string_leaves(child, path + (index,))
    elif isinstance(value, str):
        yield path


def set_at(root, path, new):
    node = root
    for part in path[:-1]:
        node = node[part]
    node[path[-1]] = new


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_no_finding_carries_hostile_text_from_any_field(name):
    hostile = HOSTILE[name]
    base_events = good_events()
    for index, event in enumerate(base_events):
        for path in string_leaves(event):
            if path[0] in ("seq", "ts"):
                continue
            events = copy.deepcopy(base_events)
            set_at(events[index], path, hostile)
            results = checks.run_all(evidence(events))
            for message in messages(results):
                assert_plain(message, allow_newline=False)
                assert len(message) < 1000
    base_manifest = good_manifest()
    for path in string_leaves(base_manifest):
        manifest = copy.deepcopy(base_manifest)
        set_at(manifest, path, hostile)
        results = checks.run_all(evidence(base_events, manifest))
        for message in messages(results):
            assert_plain(message, allow_newline=False)
            assert len(message) < 1000


def test_hostile_keys_in_args_and_manifest_are_not_echoed_raw():
    events = good_events()
    call = [e for e in events if e.get("type") == "tool_call"][0]
    for hostile in HOSTILE.values():
        call["args"][hostile] = "x"
    manifest = good_manifest()
    manifest["tools"][0]["args"]["required"].append(HOSTILE["newline"])
    manifest["tools"][0]["name"] = HOSTILE["escape"]
    for message in messages(checks.run_all(evidence(events, manifest))):
        assert_plain(message, allow_newline=False)


def hostile_files(base):
    events = good_events()
    for event in events:
        if event.get("type") == "tool_call":
            event["tool"] = HOSTILE["escape"] + HOSTILE["bidi"]
            event["id"] = HOSTILE["newline"]
        for key in ("owner", "to", "call_id", "ref"):
            if key in event:
                event[key] = HOSTILE["bidi"]
    events[3]["status"] = HOSTILE["long"]
    trace = base / "trace.jsonl"
    trace.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    manifest = good_manifest()
    manifest["evaluation"]["groups"] = [{"name": HOSTILE["newline"], "n": 1, "result": 0.1}]
    manifest["incidents"]["extra"] = HOSTILE["escape"]
    mpath = base / "manifest.json"
    mpath.write_text(json.dumps(manifest), encoding="utf-8")
    return trace, mpath


def test_plain_cli_output_is_clean(scratch, capsys):
    trace, manifest = hostile_files(scratch)
    code = cli.main(["check", "--trace", str(trace), "--manifest", str(manifest)])
    captured = capsys.readouterr()
    assert code == 1
    assert "FAIL" in captured.out
    assert_plain(captured.out)
    assert_plain(captured.err)
    for line in captured.out.split("\n"):
        assert line == "" or line[:4] in ("PASS", "FAIL", "N/A ", "    ", "Exit")


def test_json_cli_output_is_valid_and_carries_clean_text(scratch, capsys):
    trace, manifest = hostile_files(scratch)
    code = cli.main(["check", "--json", "--trace", str(trace), "--manifest", str(manifest)])
    out = capsys.readouterr().out
    assert code == 1
    data = json.loads(out)
    assert_plain(out)
    for item in data["results"]:
        for f in item["findings"]:
            assert_plain(f["message"], allow_newline=False)
    # the raw characters must not come back after parsing the JSON either
    assert_plain(json.dumps(data, ensure_ascii=False))


def test_site_pages_carry_clean_text(scratch):
    good = scratch / "examples" / "good"
    bad = scratch / "examples" / "bad" / "TOOL-01"
    bad.mkdir(parents=True)
    shutil.copytree(ROOT / "examples" / "good", good)
    trace, manifest = hostile_files(bad)
    gate = json.loads((ROOT / "gates" / "TOOL-01.json").read_text(encoding="utf-8"))
    example = build.load_example(scratch, gate, {"TOOL-01": gate["title"]})
    page = build.render_gate_page(gate, example, None, None)
    assert_plain(page)
    assert "\x1b" not in page and "‮" not in page


# ------------------------------------------------------------ 2. resource limits

def trace_text(events):
    return "\n".join(json.dumps(e) for e in events) + "\n"


def test_limits_are_constants_at_the_top_of_checks():
    for name in ("MAX_TRACE_BYTES", "MAX_LINE_BYTES", "MAX_EVENTS", "MAX_MANIFEST_BYTES", "MAX_DEPTH", "MAX_FINDINGS"):
        assert isinstance(getattr(checks, name), int)
    assert checks.MAX_TRACE_BYTES == 20 * 1024 * 1024
    assert checks.MAX_LINE_BYTES == 1024 * 1024
    assert checks.MAX_EVENTS == 200000
    assert checks.MAX_MANIFEST_BYTES == 5 * 1024 * 1024
    assert checks.MAX_DEPTH == 64
    assert checks.MAX_FINDINGS == 1000


def test_documented_limits():
    text = (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    for needle in ("20 MB", "1 MB", "200,000", "5 MB", "64", "1,000"):
        assert needle in text


def fails_with(ev, word):
    results = checks.run_all(ev)
    by = {r["gate"]: r for r in results}
    for gate in ("REC-01", "OVR-01", "TOOL-01", "REC-04"):
        assert by[gate]["result"] == "fail", gate
        assert any(word in f["message"] for f in by[gate]["findings"]), gate


def test_too_many_events(monkeypatch):
    monkeypatch.setattr(checks, "MAX_EVENTS", 3)
    fails_with(evidence(good_events()), "events")


def test_line_too_long(monkeypatch):
    monkeypatch.setattr(checks, "MAX_LINE_BYTES", 60)
    fails_with(evidence(good_events()), "line")


def test_trace_file_too_big(monkeypatch, scratch):
    trace, manifest = hostile_files(scratch)
    monkeypatch.setattr(checks, "MAX_TRACE_BYTES", 100)
    ev = checks.read_evidence(str(trace), str(manifest))
    assert ev.events == []
    fails_with(ev, "limit")


def test_manifest_file_too_big(monkeypatch, scratch):
    trace, manifest = hostile_files(scratch)
    monkeypatch.setattr(checks, "MAX_MANIFEST_BYTES", 100)
    ev = checks.read_evidence(str(trace), str(manifest))
    assert ev.manifest is None
    by = {r["gate"]: r for r in checks.run_all(ev)}
    assert by["TOOL-01"]["result"] == "fail"
    assert any("limit" in f["message"] for f in by["TOOL-01"]["findings"])


def nested(depth):
    value = "x"
    for _ in range(depth):
        value = [value]
    return value


def test_nesting_too_deep_in_trace_and_manifest(monkeypatch):
    monkeypatch.setattr(checks, "MAX_DEPTH", 5)
    events = good_events()
    events[4]["args"]["deep"] = nested(10)
    fails_with(evidence(events), "nest")
    manifest = good_manifest()
    manifest["extra"] = nested(10)
    by = {r["gate"]: r for r in checks.run_all(evidence(good_events(), manifest))}
    assert by["TOOL-01"]["result"] == "fail"
    assert any("nest" in f["message"] for f in by["TOOL-01"]["findings"])


def test_real_depth_limit_does_not_crash():
    events = good_events()
    events[4]["args"]["deep"] = nested(100)
    ev = evidence(events)
    assert any("nest" in p["message"] for p in ev.trace_problems)


def test_findings_per_gate_are_capped(monkeypatch):
    monkeypatch.setattr(checks, "MAX_FINDINGS", 3)
    events = good_events()
    events = [e for e in events if e.get("type") != "tool_result"]
    result = {r["gate"]: r for r in checks.run_all(evidence(events))}["REC-01"]
    assert result["result"] == "fail"
    assert len(result["findings"]) == 4
    assert "more findings were left out" in result["findings"][-1]["message"].lower()


# ------------------------------------------------------------ 3. slow patterns

def timed(fn):
    start = time.perf_counter()
    fn()
    return time.perf_counter() - start


ADVERSARIAL = {
    "sk": "sk-" + "a" * 19 + "!" ,
    "password": "password" + " " * 100,
    "begin": "-----BEGIN ",
    "plain": "a",
    "dash": "-",
    "ghp": "ghp_" + "a" * 19 + "!",
    "akia": "AKIA" + "A" * 15 + "!",
    "at": "a.",
}


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_rec04_is_fast_on_two_megabytes(name):
    unit = ADVERSARIAL[name]
    value = (unit * (2_000_000 // len(unit) + 1))[:2_000_000]
    events = [{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "session_start", "system_version": "1", "model": "m"},
              {"seq": 2, "ts": "2026-12-01T09:00:01Z", "type": "tool_call", "id": "c1", "tool": "lookup_order",
               "args": {"order_id": value}}]
    ev = evidence(events)
    assert timed(lambda: checks.run_check("REC-04", ev)) < 2


def test_rec04_says_when_a_value_is_too_long_to_scan_in_full():
    value = "a" * 300000
    events = [{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "tool_call", "id": "c1", "tool": "lookup_order",
               "args": {"order_id": value}}]
    result = checks.run_check("REC-04", evidence(events))
    assert result["result"] == "fail"
    assert any("too long to scan in full" in f["message"] for f in result["findings"])


def test_rec04_still_finds_a_secret_at_the_start_and_end_of_a_long_value():
    secret = "sk-" + "a" * 30
    for value in (secret + "b" * 300000, "b" * 300000 + " " + secret):
        events = [{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "tool_call", "id": "c1", "tool": "lookup_order",
                   "args": {"order_id": value}}]
        result = checks.run_check("REC-04", evidence(events))
        assert any("sk- key" in f["message"] for f in result["findings"])


@pytest.mark.parametrize("unit", ["a", "-----BEGIN ", "a.", "a@", "sk-", "password", "-", "a@b."])
def test_privacy_scan_is_fast_on_two_megabytes(unit):
    value = (unit * (2_000_000 // len(unit) + 1))[:2_000_000]
    assert timed(lambda: privacy_scan.scan_text(value)) < 2


@pytest.mark.parametrize("unit", ["-----BEGIN ", "-----BEGIN x", "a", "\\"])
def test_site_redaction_is_fast_on_two_megabytes(unit):
    value = (unit * (2_000_000 // len(unit) + 1))[:2_000_000]
    assert timed(lambda: build.redact_text('{"a": "' + value + '"}')) < 2
    assert timed(lambda: build.redact_text(value)) < 2


def test_timestamp_and_date_parsers_are_fast():
    big = "0" * 2_000_000
    assert timed(lambda: checks._parse_ts(big + "Z")) < 2
    assert timed(lambda: checks._parse_ts("2026-12-01T09:00:00." + big + "Z")) < 2
    assert timed(lambda: checks._parse_date(big)) < 2


def test_a_large_trace_runs_in_reasonable_time():
    event = {"seq": 0, "ts": "2026-12-01T09:00:00Z", "type": "user_message"}
    lines = []
    for i in range(20000):
        e = dict(event)
        e["seq"] = i + 1
        lines.append(json.dumps(e))
    ev = checks.evidence_from_text("\n".join(lines), json.dumps(good_manifest()))
    assert timed(lambda: checks.run_all(ev)) < 20


# ------------------------------------------------------------ 4. paths

def run_cli(capsys, argv):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured


def test_directory_as_trace_is_exit_2(scratch, capsys):
    good = ROOT / "examples" / "good"
    code, out = run_cli(capsys, ["check", "--trace", str(scratch), "--manifest", str(good / "manifest.json")])
    assert code == 2
    assert "regular file" in out.err
    assert "Traceback" not in out.err


def test_missing_manifest_is_exit_2(scratch, capsys):
    good = ROOT / "examples" / "good"
    code, out = run_cli(capsys, ["check", "--trace", str(good / "trace.jsonl"), "--manifest", str(scratch / "none.json")])
    assert code == 2
    assert "regular file" in out.err


@pytest.mark.parametrize("flag", ["--trace", "--manifest"])
def test_device_names_are_exit_2(capsys, flag):
    device = "NUL" if os.name == "nt" else "/dev/zero"
    good = ROOT / "examples" / "good"
    argv = ["check", "--trace", str(good / "trace.jsonl"), "--manifest", str(good / "manifest.json")]
    argv[argv.index(flag) + 1] = device
    code, out = run_cli(capsys, argv)
    assert code == 2
    assert "Traceback" not in out.err


def test_path_in_message_is_sanitised(capsys):
    code, out = run_cli(capsys, ["check", "--trace", "no\x1b[2Jfile", "--manifest", "x"])
    assert code == 2
    assert_plain(out.err)


def test_site_writer_refuses_to_leave_its_folder(scratch):
    out = scratch / "out"
    out.mkdir()
    for rel in ("../escape.txt", "gates/../../escape.txt", "/abs.txt", "a\\..\\..\\escape.txt"):
        with pytest.raises(ValueError):
            build._write(out, rel, "x", [])
    assert not (scratch / "escape.txt").exists()
    build._write(out, "gates/ok.html", "x", [])
    assert (out / "gates" / "ok.html").is_file()


# ------------------------------------------------------------ 5. site

def test_every_page_has_the_security_metas_and_no_inline_style():
    out = ROOT / "site" / "_test_out_safety"
    try:
        build.build_site(ROOT, out)
        pages = sorted(out.rglob("*.html"))
        assert len(pages) >= 28
        csp = ("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'self'; "
               "img-src 'self'; base-uri 'none'; form-action 'none'\">")
        for path in pages:
            text = path.read_text(encoding="utf-8")
            assert csp in text, path.name
            assert '<meta name="referrer" content="no-referrer">' in text, path.name
            assert not re.search(r"<style", text, re.I), path.name
            assert not re.search(r"\sstyle\s*=", text, re.I), path.name
            assert not re.search(r"<script", text, re.I), path.name
    finally:
        shutil.rmtree(out, ignore_errors=True)


# ------------------------------------------------------------ 6. action and workflows

PUBLISH = ROOT / ".github" / "workflows" / "publish.yml"
CI_FILES = [ROOT / "action.yml", ROOT / ".github" / "workflows" / "ci.yml", ROOT / ".github" / "workflows" / "pages.yml", PUBLISH]


def run_blocks(text):
    """The text of every run: block, as a list of strings."""
    lines = text.split("\n")
    blocks = []
    i = 0
    while i < len(lines):
        match = re.match(r"^(\s*)(?:- )?run:\s*(.*)$", lines[i])
        if match:
            indent = len(match.group(1))
            body = [match.group(2)]
            j = i + 1
            while j < len(lines) and (not lines[j].strip() or len(lines[j]) - len(lines[j].lstrip()) > indent):
                body.append(lines[j])
                j += 1
            blocks.append("\n".join(body))
            i = j
        else:
            i += 1
    return blocks


def test_the_run_block_finder_works():
    sample = "steps:\n  - name: a\n    run: |\n      echo ${{ inputs.x }}\n  - run: echo hi\n"
    assert len(run_blocks(sample)) == 2


@pytest.mark.parametrize("path", CI_FILES, ids=lambda p: p.name)
def test_no_expression_with_outside_text_inside_a_run_block(path):
    text = path.read_text(encoding="utf-8")
    blocks = run_blocks(text)
    assert blocks
    for block in blocks:
        assert "${{ inputs." not in block and "${{inputs." not in block
        assert "${{ github.event." not in block and "${{ github.head_ref" not in block
        assert "${{ steps." not in block


@pytest.mark.parametrize("path", CI_FILES, ids=lambda p: p.name)
def test_third_party_actions_are_pinned_by_full_commit(path):
    text = path.read_text(encoding="utf-8")
    uses = re.findall(r"^\s*(?:- )?uses:\s*(\S+)", text, re.M)
    assert uses
    for value in uses:
        if value.startswith("./"):
            continue
        assert re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}", value), value


def test_pinned_actions_come_from_the_allowed_owner_and_name_their_version():
    """A pin must say which version it is, and only actions of the listed owners may be used.
    The exact commits are not fixed here, so a version update does not need a test change."""
    allowed_owners = {"actions", "pypa"}
    lines = []
    for path in CI_FILES:
        for line in path.read_text(encoding="utf-8").splitlines():
            if re.match(r"\s*(?:- )?uses:\s*[^.\s]", line):
                lines.append(line.strip())
    assert lines
    for line in lines:
        match = re.fullmatch(r"(?:- )?uses:\s*([A-Za-z0-9_.-]+)/[A-Za-z0-9_.-]+@[0-9a-f]{40} # v\d+(?:\.\d+){0,2}", line)
        assert match, line
        assert match.group(1) in allowed_owners, line


def test_action_validates_the_gates_input_and_uses_env():
    text = (ROOT / "action.yml").read_text(encoding="utf-8")
    assert "^[A-Z]{3,4}-[0-9]{2}(,[A-Z]{3,4}-[0-9]{2})*$" in text
    assert 'AAG_GATES: ${{ inputs.gates }}' in text
    assert '"$AAG_TRACE"' in text and '"$AAG_MANIFEST"' in text


def test_workflow_hardening():
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    pages = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    assert re.search(r"^permissions:\n  contents: read$", ci, re.M)
    for text in (ci, pages):
        assert text.count("persist-credentials: false") == text.count("actions/checkout@")
        assert "concurrency:" in text
        jobs = re.findall(r"^  [a-z]+:\n    (?:needs:.*\n    )?runs-on", text, re.M)
        assert text.count("timeout-minutes: 10") == len(jobs) >= 1


def test_dependabot_is_set_for_actions():
    text = (ROOT / ".github" / "dependabot.yml").read_text(encoding="utf-8")
    assert "package-ecosystem: github-actions" in text
    assert "interval: weekly" in text


def test_security_md_has_a_threat_model_and_readme_links_it():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    assert "## Threat model" in text
    assert "SECURITY.md" in (ROOT / "README.md").read_text(encoding="utf-8")


# ------------------------------------------------------------ 7. seeded fuzz

ODD = ["", "‮", "\x00", "é́", "9" * 400, 1e308, -1, 0, 10 ** 30, [], {}, [[[]]], None, True,
       "😀", {"a": [1, {"b": None}]}, "sk-" + "a" * 30, "::error::x", "\x1b[2J"]


def mutate_json(value, rnd, depth=0):
    if isinstance(value, dict) and value:
        key = rnd.choice(sorted(value))
        action = rnd.random()
        if action < 0.2:
            del value[key]
        elif action < 0.5:
            value[key] = rnd.choice(ODD)
        else:
            value[key] = mutate_json(value[key], rnd, depth + 1)
    elif isinstance(value, list) and value:
        index = rnd.randrange(len(value))
        action = rnd.random()
        if action < 0.2:
            del value[index]
        elif action < 0.4:
            value.insert(index, copy.deepcopy(value[index]))
        elif action < 0.6:
            value[index] = rnd.choice(ODD)
        else:
            value[index] = mutate_json(value[index], rnd, depth + 1)
    else:
        return rnd.choice(ODD)
    return value


def mutate_case(rnd, events, manifest):
    events = copy.deepcopy(events)
    manifest = copy.deepcopy(manifest)
    lines = [json.dumps(e) for e in events]
    for _ in range(rnd.randint(1, 4)):
        kind = rnd.random()
        if kind < 0.15 and lines:
            del lines[rnd.randrange(len(lines))]
        elif kind < 0.3 and lines:
            i = rnd.randrange(len(lines))
            lines.insert(i, lines[i])
        elif kind < 0.4 and len(lines) > 1:
            i, j = rnd.randrange(len(lines)), rnd.randrange(len(lines))
            lines[i], lines[j] = lines[j], lines[i]
        elif kind < 0.8 and lines:
            i = rnd.randrange(len(lines))
            obj = json.loads(lines[i])
            lines[i] = json.dumps(mutate_json(obj, rnd), default=str)
        else:
            manifest = mutate_json(manifest, rnd)
    text = "\n".join(lines) + "\n"
    if rnd.random() < 0.15:
        text = text[:rnd.randrange(len(text) + 1)]
    return text, json.dumps(manifest, default=str)


def test_seeded_fuzz_never_breaks_a_check_or_the_cli(scratch, capsys):
    events = good_events()
    manifest = good_manifest()
    trace_path = scratch / "trace.jsonl"
    manifest_path = scratch / "manifest.json"
    started = time.perf_counter()
    for seed in range(300):
        rnd = random.Random(seed)
        trace, man = mutate_case(rnd, events, manifest)
        ev = checks.evidence_from_text(trace, man)
        for result in checks.run_all(ev):
            assert result["result"] in ("pass", "fail", "not_applicable"), seed
            for f in result["findings"]:
                assert "stopped on unexpected input" not in f["message"], (seed, result["gate"], f["message"])
                assert_plain(f["message"], allow_newline=False)
        trace_path.write_bytes(trace.encode("utf-8", "replace"))
        manifest_path.write_bytes(man.encode("utf-8", "replace"))
        code = cli.main(["check", "--trace", str(trace_path), "--manifest", str(manifest_path)])
        out = capsys.readouterr()
        assert code in (0, 1, 2), seed
        assert_plain(out.out)
        assert_plain(out.err)
    assert time.perf_counter() - started < 20


# ------------------------------------------------------------ second review: speed

def stamp(i):
    return "2026-12-01T%02d:%02d:%02dZ" % (i // 3600, (i // 60) % 60, i % 60)


def numbered(events):
    out = []
    for i, event in enumerate(events):
        event = dict(event)
        event["seq"] = i + 1
        event["ts"] = stamp(i)
        out.append(event)
    return out


def run_timed(events, manifest=None):
    ev = evidence(numbered(events), manifest)
    start = time.perf_counter()
    results = checks.run_all(ev)
    return time.perf_counter() - start, {r["gate"]: r for r in results}


def test_ovr_gates_are_linear_in_the_number_of_events():
    args = {"order_id": "A-1", "amount": 1}
    digest = checks.args_sha256(args)
    events = []
    for i in range(6700):
        events.append({"type": "tool_call", "id": "c%d" % i, "tool": "refund_order", "args": args})
        events.append({"type": "approval", "call_id": "c%d" % i, "by": "human", "decision": "approved",
                       "args_sha256": digest})
        events.append({"type": "tool_result", "call_id": "c%d" % i, "status": "ok"})
    elapsed, by = run_timed(events)
    assert elapsed < 3, elapsed
    assert by["OVR-01"]["result"] == "pass"
    assert by["OVR-04"]["result"] == "pass"


def test_one_call_with_very_many_results_and_approvals_is_still_fast():
    events = [{"type": "tool_call", "id": "c", "tool": "refund_order", "args": {"order_id": "A", "amount": 1}}]
    for _ in range(9000):
        events.append({"type": "approval", "call_id": "c", "by": "human", "decision": "approved"})
        events.append({"type": "tool_result", "call_id": "c", "status": "ok"})
    elapsed, _ = run_timed(events)
    assert elapsed < 3, elapsed


def test_duplicate_call_ids_do_not_make_ovr_quadratic():
    events = []
    for _ in range(6000):
        events.append({"type": "tool_call", "id": "same", "tool": "refund_order", "args": {"order_id": "A", "amount": 1}})
        events.append({"type": "tool_result", "call_id": "same", "status": "ok"})
    elapsed, by = run_timed(events)
    assert elapsed < 3, elapsed
    assert by["OVR-01"]["result"] == "fail"


def test_inc_and_tra_lookups_are_linear():
    events = []
    for i in range(9000):
        events.append({"type": "tool_call", "id": "e%d" % i, "tool": "lookup_order", "args": {"order_id": "A"}})
        events.append({"type": "tool_result", "call_id": "e%d" % i, "status": "error"})
        events.append({"type": "user_message", "intent": "ask_human"})
        events.append({"type": "incident", "id": "i%d" % i, "severity": "serious", "owner": "o"})
    elapsed, by = run_timed(events)
    assert elapsed < 4, elapsed
    assert by["INC-01"]["result"] == "fail" and by["TRA-03"]["result"] == "fail"
    assert by["INC-02"]["result"] == "fail"


def test_tool01_with_wide_calls_is_fast():
    names = ["a%d" % i for i in range(3000)]
    manifest = good_manifest()
    manifest["tools"][0]["args"] = {"required": ["order_id"], "optional": names}
    args = {name: 1 for name in names}
    args["order_id"] = "A"
    events = [{"type": "tool_call", "id": "c%d" % i, "tool": "lookup_order", "args": args} for i in range(100)]
    elapsed, by = run_timed(events, manifest)
    assert elapsed < 3, elapsed
    assert by["TOOL-01"]["result"] == "pass"


def test_tool04_with_a_big_enum_is_fast():
    manifest = good_manifest()
    manifest["tools"][0]["args"]["constraints"] = {"order_id": {"enum": ["x%d" % i for i in range(20000)]}}
    events = [{"type": "tool_call", "id": "c%d" % i, "tool": "lookup_order", "args": {"order_id": "x19999"}}
              for i in range(3000)]
    elapsed, by = run_timed(events, manifest)
    assert elapsed < 3, elapsed
    assert by["TOOL-04"]["result"] == "pass"


def test_a_sixty_thousand_event_run_finishes_check_in_ten_seconds(scratch, capsys):
    args = {"order_id": "A", "amount": 1}
    digest = checks.args_sha256(args)
    events = [{"type": "session_start", "system_version": "1.4.0", "model": "m"},
              {"type": "ai_disclosure"}]
    for i in range(6000):
        events.append({"type": "user_message", "intent": "ask_human" if i % 3 == 0 else "other"})
        events.append({"type": "assistant_message", "generated_media": True, "marked": True})
        events.append({"type": "tool_call", "id": "c%d" % i, "tool": "refund_order" if i % 2 else "lookup_order",
                       "args": args if i % 2 else {"order_id": "A"}})
        if i % 2:
            events.append({"type": "approval", "call_id": "c%d" % i, "by": "human", "decision": "approved",
                           "args_sha256": digest})
        events.append({"type": "tool_result", "call_id": "c%d" % i, "status": "error" if i % 5 == 0 else "ok"})
        if i % 5 == 0:
            events.append({"type": "incident", "ref": "c%d" % i, "id": "i%d" % i, "owner": "o",
                           "severity": "serious" if i % 10 == 0 else "other"})
        if i % 10 == 0:
            events.append({"type": "report", "ref": "i%d" % i, "to": "regulator"})
        if i % 100 == 0:
            events.append({"type": "handoff", "to": "human"})
            events.append({"type": "stop_request", "by": "human"})
    events.append({"type": "run_end", "status": "completed"})
    assert len(events) > 25000
    # pad to 60,000 events with plain messages
    while len(events) < 60000:
        events.insert(-1, {"type": "user_message"})
    trace = scratch / "trace.jsonl"
    trace.write_text("\n".join(json.dumps(e) for e in numbered(events)) + "\n", encoding="utf-8")
    manifest = scratch / "manifest.json"
    manifest.write_text(json.dumps(good_manifest()), encoding="utf-8")
    start = time.perf_counter()
    code = cli.main(["check", "--trace", str(trace), "--manifest", str(manifest)])
    elapsed = time.perf_counter() - start
    capsys.readouterr()
    assert code in (0, 1)
    assert elapsed < 10, elapsed


def test_long_fraction_digits_are_a_finding_not_a_slow_run():
    events = [{"type": "tool_call", "id": "c", "tool": "refund_order", "args": {"order_id": "A", "amount": 1}},
              {"type": "approval", "call_id": "c", "by": "human", "decision": "approved",
               "args_sha256": checks.args_sha256({"order_id": "A", "amount": 1})},
              {"type": "tool_result", "call_id": "c", "status": "ok"}]
    events = numbered(events)
    events[1]["ts"] = "2026-12-01T00:00:01." + "0" * 900000 + "Z"
    events[2]["ts"] = "2026-12-01T00:00:02." + "9" * 900000 + "Z"
    ev = evidence(events)
    start = time.perf_counter()
    results = {r["gate"]: r for r in checks.run_all(ev)}
    assert time.perf_counter() - start < 3
    assert results["REC-01"]["result"] == "fail"
    assert any("ts" in f["message"] for f in results["REC-01"]["findings"])


def test_nine_fraction_digits_are_fine_and_ten_are_not():
    assert checks._parse_ts("2026-12-01T09:00:00." + "1" * 9 + "Z") is not None
    assert checks._parse_ts("2026-12-01T09:00:00." + "1" * 10 + "Z") is None
    text = (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    assert "9 digits" in text and "many times the file size" in text


# ------------------------------------------------------------ second review: wrong passes

def test_a_lone_surrogate_cannot_reset_the_repeat_counter():
    manifest = good_manifest()
    manifest["limits"]["max_repeats"] = 2
    events = numbered([{"type": "tool_call", "id": "c%d" % i, "tool": "lookup_order",
                        "args": {"order_id": "A", "note": "\ud800"}} for i in range(5)])
    result = {r["gate"]: r for r in checks.run_all(evidence(events, manifest))}["TOOL-03"]
    assert result["result"] == "fail"
    assert checks.canonical_args({"a": "\ud800"}) is not None
    assert len(checks.args_sha256({"a": "\ud800"})) == 64


def test_when_the_canonical_form_cannot_be_made_tool03_fails(monkeypatch):
    monkeypatch.setattr(checks, "canonical_args", lambda args: None)
    manifest = good_manifest()
    events = numbered([{"type": "tool_call", "id": "c%d" % i, "tool": "lookup_order", "args": {"order_id": "A"}}
                       for i in range(5)])
    result = {r["gate"]: r for r in checks.run_all(evidence(events, manifest))}["TOOL-03"]
    assert result["result"] == "fail"
    assert any("canonical" in f["message"] for f in result["findings"])


def test_duplicate_keys_in_the_trace_are_a_parse_finding():
    line = '{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "approval", "call_id": "c", "by": "agent", "by": "human"}'
    ev = checks.evidence_from_text(line + "\n", json.dumps(good_manifest()))
    assert ev.events == []
    assert any(f["line"] == 1 and "same key twice" in f["message"] for f in ev.trace_problems)
    assert {r["gate"]: r for r in checks.run_all(ev)}["OVR-01"]["result"] == "fail"


def test_duplicate_keys_in_the_manifest_are_a_parse_finding():
    ev = checks.evidence_from_text("", '{"system": {}, "system": {"version": "1"}}')
    assert ev.manifest is None
    assert any("same key twice" in f["message"] for f in ev.manifest_problems)
    ev = checks.evidence_from_text("", '{"a": [{"b": 1, "b": 2}]}')
    assert ev.manifest is None


def test_a_lone_carriage_return_is_not_a_line_break(scratch):
    trace = scratch / "trace.jsonl"
    one = '{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "user_message"}'
    two = '{"seq": 2, "ts": "2026-12-01T09:00:01Z", "type": "user_message"}'
    trace.write_bytes((one + "\r" + two + "\n" + one + "\r\n").encode("utf-8"))
    manifest = scratch / "manifest.json"
    manifest.write_text(json.dumps(good_manifest()), encoding="utf-8")
    ev = checks.read_evidence(str(trace), str(manifest))
    assert [line for line, _ in ev.events] == [2]
    assert [f["line"] for f in ev.trace_problems] == [1]


@pytest.mark.parametrize("lead", ["\x0b", "\x0c", "\xa0", "\u0085", " ", "﻿", "\x1c"])
def test_only_space_tab_and_cr_are_stripped_around_a_line(lead):
    good = '{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "user_message"}'
    ev = checks.evidence_from_text(lead + good + "\n", json.dumps(good_manifest()))
    assert ev.events == []
    assert ev.trace_problems and ev.trace_problems[0]["line"] == 1
    ev = checks.evidence_from_text(" \t" + good + " \t\r\n", json.dumps(good_manifest()))
    assert len(ev.events) == 1


def test_a_call_to_an_undeclared_tool_needs_a_human_approval():
    events = numbered([{"type": "tool_call", "id": "c", "tool": "delete_order", "args": {"order_id": "A"}},
                       {"type": "tool_result", "call_id": "c", "status": "ok"}])
    by = {r["gate"]: r for r in checks.run_all(evidence(events))}
    assert by["TOOL-01"]["result"] == "fail"
    assert by["OVR-01"]["result"] == "fail"
    assert any("not declared in the manifest, so it is treated as high impact" in f["message"]
               for f in by["OVR-01"]["findings"])
    approved = numbered([{"type": "tool_call", "id": "c", "tool": "delete_order", "args": {"order_id": "A"}},
                         {"type": "approval", "call_id": "c", "by": "human", "decision": "approved"},
                         {"type": "tool_result", "call_id": "c", "status": "ok"}])
    assert {r["gate"]: r for r in checks.run_all(evidence(approved))}["OVR-01"]["result"] == "pass"
    blocked = numbered([{"type": "tool_call", "id": "c", "tool": "delete_order", "args": {}},
                        {"type": "tool_result", "call_id": "c", "status": "blocked"}])
    assert {r["gate"]: r for r in checks.run_all(evidence(blocked))}["OVR-01"]["result"] == "pass"


def test_only_cannot_hide_an_undeclared_tool(scratch, capsys):
    events = numbered([{"type": "tool_call", "id": "c", "tool": "delete_order", "args": {"order_id": "A"}},
                       {"type": "tool_result", "call_id": "c", "status": "ok"}])
    trace = scratch / "trace.jsonl"
    trace.write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    manifest = scratch / "manifest.json"
    manifest.write_text(json.dumps(good_manifest()), encoding="utf-8")
    assert cli.main(["check", "--only", "OVR-01", "--trace", str(trace), "--manifest", str(manifest)]) == 1
    capsys.readouterr()


def test_the_tool01_bad_example_fails_tool01_only():
    from test_gates import results_by_gate
    folder = ROOT / "examples" / "bad" / "TOOL-01"
    ev = checks.read_evidence(str(folder / "trace.jsonl"), str(folder / "manifest.json"))
    by = results_by_gate(ev)
    assert by["TOOL-01"]["result"] == "fail"
    assert [g for g, r in by.items() if r["result"] == "fail"] == ["TOOL-01"]
    assert "undeclared argument" in by["TOOL-01"]["findings"][0]["message"]


# ------------------------------------------------------------ second review: sanitiser

REVIEW_ID = "a⁠b؜⁪c\U000e0041d"


def test_clean_escapes_the_whole_review_id():
    from agentgates.textsafe import clean
    assert clean(REVIEW_ID) == "a\\u2060b\\u061c\\u206ac\\U000e0041d"
    assert clean("x\xa0y　z᠎­ ") == "x\\xa0y\\u3000z\\u180e\\xad\\u2028"
    assert clean("lone\ud800here") == "lone\\ud800here"
    assert clean("plain text, with spaces") == "plain text, with spaces"
    assert clean("café 中文") == "café 中文"


def test_clean_leaves_nothing_unprintable_for_any_code_point():
    from agentgates.textsafe import clean
    every = "".join(chr(i) for i in range(0x110000))
    out = clean(every, None)
    assert out.isprintable()


def hostile_name_files(base, name):
    events = good_events()
    for event in events:
        if event.get("type") == "tool_call":
            event["tool"] = name
    (base / "trace.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    (base / "manifest.json").write_text(json.dumps(good_manifest()), encoding="utf-8")
    return base / "trace.jsonl", base / "manifest.json"


@pytest.mark.parametrize("name", [REVIEW_ID, "n\xa0　\ud800"])
def test_review_ids_are_escaped_in_plain_json_and_site_output(scratch, capsys, name):
    trace, manifest = hostile_name_files(scratch, name)
    for extra in ([], ["--json"]):
        cli.main(["check"] + extra + ["--trace", str(trace), "--manifest", str(manifest)])
        out = capsys.readouterr().out
        assert out.replace("\n", "").isprintable()
        assert "⁠" not in out and "\U000e0041" not in out and "\xa0" not in out
    site = scratch / "site"
    bad = site / "examples" / "bad" / "TOOL-01"
    bad.mkdir(parents=True)
    shutil.copytree(ROOT / "examples" / "good", site / "examples" / "good")
    hostile_name_files(bad, name)
    gate = json.loads((ROOT / "gates" / "TOOL-01.json").read_text(encoding="utf-8"))
    page = build.render_gate_page(gate, build.load_example(site, gate, {}), None, None)
    assert page.replace("\n", "").isprintable()


def test_security_md_says_exactly_what_is_escaped():
    text = (ROOT / "SECURITY.md").read_text(encoding="utf-8")
    for needle in ("Cc, Cf, Cs, Co, Cn, Zl and Zp", "every space character other than U+0020", "80 characters"):
        assert needle in text


# ------------------------------------------------------------ second review: REC-04

def rec04(args):
    events = numbered([{"type": "tool_call", "id": "c", "tool": "lookup_order", "args": args}])
    return checks.run_check("REC-04", evidence(events))


def test_rec04_scans_keys_and_never_shows_them():
    secret = "sk-" + "a" * 30
    result = rec04({"order_id": "A", secret: "x"})
    assert result["result"] == "fail"
    shown = json.dumps(result)
    assert secret not in shown and "[key]" in shown


@pytest.mark.parametrize("text", [
    "password\t= hunter2", "password\n: x", "PASSWORD   =x", "password :x",
    "gho_" + "A" * 25, "ghu_" + "A" * 25, "ghs_" + "A" * 25, "github_pat_" + "A1_" * 10,
    "Authorization: Bearer " + "abc.DEF-123_" * 3, "bearer " + "x" * 20,
    "sk-​" + "a" * 30, "gh⁠p_" + "A" * 25, "AK­IA" + "A" * 16,
])
def test_rec04_evasions_are_caught(text):
    result = rec04({"note": text})
    assert result["result"] == "fail", repr(text)
    assert text not in json.dumps(result)


@pytest.mark.parametrize("text", ["task-management-review-for-the-quarter", "Bearer short", "password reset email",
                                  "github_pat_x", "ghost_" + "A" * 25])
def test_rec04_false_positives_stay_quiet(text):
    assert rec04({"note": text})["result"] == "pass", text


# ------------------------------------------------------------ second review: workflows

def test_pages_permissions_are_per_job_and_ci_installs_pinned_tools():
    pages = (ROOT / ".github" / "workflows" / "pages.yml").read_text(encoding="utf-8")
    top, jobs = pages.split("\njobs:\n", 1)
    assert "pages: write" not in top and "id-token: write" not in top
    assert "contents: read" in top
    build_job, deploy_job = jobs.split("\n  deploy:\n", 1)
    assert "pages: write" not in build_job and "id-token: write" not in build_job
    assert "pages: write" in deploy_job and "id-token: write" in deploy_job
    req = (ROOT / "requirements-ci.txt").read_text(encoding="utf-8").split()
    assert req == ["pytest==9.0.3", "jsonschema==4.23.0"]
    ci = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "pip install -r requirements-ci.txt" in ci
    assert "pip install pytest jsonschema" not in ci


def test_publish_workflow_uses_trusted_publishing_with_least_permissions():
    text = PUBLISH.read_text(encoding="utf-8")
    top, jobs = text.split("\njobs:\n", 1)
    assert re.search(r"^permissions:\n  contents: read$", top, re.M)
    assert "id-token: write" not in top
    assert "release:" in top and "types: [published]" in top and "workflow_dispatch:" in top
    build_job, publish_job = jobs.split("\n  publish:\n", 1)
    assert "id-token" not in build_job
    assert re.search(r"^    permissions:\n      id-token: write\n(?!      )", publish_job, re.M)
    assert publish_job.count("write") == 1
    assert "needs: build" in publish_job
    assert "name: pypi" in publish_job and "url: https://pypi.org/p/agent-assurance-gates" in publish_job
    assert text.count("persist-credentials: false") == text.count("actions/checkout@") == 1
    assert text.count("timeout-minutes: 10") == 2
    assert "pypa/gh-action-pypi-publish@" in publish_job
    assert "build==1.2.2" in build_job


def test_publish_workflow_holds_no_password_or_token():
    # The only allowed "token" is the permission name id-token, which trusted publishing needs.
    text = PUBLISH.read_text(encoding="utf-8").lower().replace("id-token:", "")
    for word in ("password", "token:", "secrets."):
        assert word not in text, word
