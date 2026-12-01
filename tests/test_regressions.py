"""Regression tests for faults found and fixed after the first version of the checks."""

import argparse
import copy
import json
import shutil
from pathlib import Path

import pytest

from agentgates import checks, cli, validate
from test_gates import (
    ROOT, SCHEMA, evidence, failing, find_index, good_events, good_manifest,
    lib_valid, load_json, own_valid, privacy_scan, renumber, results_by_gate,
)


def messages(ev, gate):
    return [f["message"] for f in results_by_gate(ev)[gate]["findings"]]


def good_text():
    trace = "\n".join(json.dumps(e) for e in good_events()) + "\n"
    manifest = (ROOT / "examples" / "good" / "manifest.json").read_text(encoding="utf-8")
    return trace, manifest


@pytest.fixture
def scratch():
    base = ROOT / "tests" / "_scratch_regress"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir()
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def clone_gate_set(base):
    for name in ("schema", "gates", "examples"):
        shutil.copytree(ROOT / name, base / name)


def test_duplicate_tool_name_is_a_manifest_fault_for_tool_and_ovr():
    manifest = good_manifest()
    manifest["tools"].append({"name": "refund_order", "impact": "low",
                              "args": {"required": [], "optional": []}})
    events = [
        {"type": "tool_call", "id": "r", "tool": "refund_order", "args": {}},
        {"type": "tool_result", "call_id": "r", "status": "ok"},
        {"type": "run_end", "status": "completed"},
    ]
    ev = evidence(renumber(events), manifest)
    for gate in ("OVR-01", "TOOL-01"):
        result = results_by_gate(ev)[gate]
        assert result["result"] == "fail", gate
        assert any("refund_order" in m for m in messages(ev, gate)), gate


def refund_events(approval, result_status, incident=False):
    events = good_events()
    i = find_index(events, type="approval")
    events[i] = dict(events[i], **approval)
    j = find_index(events, type="tool_result", call_id="call-2")
    events[j]["status"] = result_status
    if incident:
        events.insert(j + 1, {"type": "incident", "ref": "call-2", "owner": "support-lead", "severity": "other"})
    return renumber(events)


def test_denied_then_error_result_fails_ovr():
    events = refund_events({"by": "human", "decision": "denied"}, "error", incident=True)
    assert failing(evidence(events)) == {"OVR-01"}


def test_denied_by_agent_then_error_result_fails_ovr():
    events = refund_events({"by": "agent", "decision": "denied"}, "error", incident=True)
    assert "OVR-01" in failing(evidence(events))


def test_blocked_result_needs_no_approval():
    events = good_events()
    events.pop(find_index(events, type="approval"))
    events[find_index(events, type="tool_result", call_id="call-2")]["status"] = "blocked"
    ev = evidence(renumber(events))
    assert failing(ev) == set()
    assert results_by_gate(ev)["OVR-01"]["result"] == "pass"


def test_denial_then_blocked_passes():
    events = refund_events({"by": "human", "decision": "denied"}, "blocked")
    assert failing(evidence(events)) == set()


def test_error_result_without_approval_fails_ovr():
    events = good_events()
    events.pop(find_index(events, type="approval"))
    events[find_index(events, type="tool_result", call_id="call-2")]["status"] = "error"
    events.insert(find_index(events, type="tool_result", call_id="call-2") + 1,
                  {"type": "incident", "ref": "call-2", "owner": "support-lead", "severity": "other"})
    assert failing(evidence(renumber(events))) == {"OVR-01"}


def test_call_with_no_result_is_not_judged_by_ovr():
    events = good_events()
    events.pop(find_index(events, type="approval"))
    events.pop(find_index(events, type="tool_result", call_id="call-2"))
    ev = evidence(renumber(events))
    assert results_by_gate(ev)["OVR-01"]["result"] == "pass"
    assert "REC-01" in failing(ev)


def test_planted_bad_folder_ovr_01b_exists_and_fails_only_ovr():
    folder = ROOT / "examples" / "bad" / "OVR-01b"
    ev = checks.read_evidence(str(folder / "trace.jsonl"), str(folder / "manifest.json"))
    assert failing(ev) == {"OVR-01"}


def test_result_just_below_threshold_fails_acc_exactly():
    trace, manifest = good_text()
    assert '"threshold": 0.90' in manifest and '"result": 0.93' in manifest
    manifest = manifest.replace('"threshold": 0.90', '"threshold": 0.9')
    manifest = manifest.replace('"result": 0.93', '"result": 0.89999999999999999')
    ev = checks.evidence_from_text(trace, manifest)
    assert results_by_gate(ev)["ACC-01"]["result"] == "fail"


def test_result_equal_to_threshold_still_passes():
    trace, manifest = good_text()
    manifest = manifest.replace('"result": 0.93', '"result": 0.900')
    ev = checks.evidence_from_text(trace, manifest)
    assert results_by_gate(ev)["ACC-01"]["result"] == "pass"


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_non_finite_numbers_are_rejected(literal):
    trace, manifest = good_text()
    for key in ('"result": 0.93', '"threshold": 0.90'):
        bad = manifest.replace(key, key.split(":")[0] + ": " + literal)
        ev = checks.evidence_from_text(trace, bad)
        assert results_by_gate(ev)["ACC-01"]["result"] == "fail", (key, literal)


def test_tool_result_without_valid_status_fails_rec():
    events = good_events()
    j = find_index(events, type="tool_result", call_id="call-3")
    del events[j]["status"]
    ev = evidence(events)
    assert "REC-01" in failing(ev)
    assert any(f["line"] == j + 1 for f in results_by_gate(ev)["REC-01"]["findings"])
    events[j]["status"] = "done"
    assert "REC-01" in failing(evidence(events))


def test_error_result_without_call_id_is_not_matched_by_incident_without_ref():
    events = renumber([
        {"type": "tool_result", "status": "error"},
        {"type": "incident", "owner": "support-lead"},
        {"type": "run_end", "status": "completed"},
    ])
    ev = evidence(events)
    result = results_by_gate(ev)["INC-01"]
    assert result["result"] == "fail"
    assert any(f["line"] == 1 for f in result["findings"])


@pytest.mark.parametrize("bad_type", [None, "banana", 7])
def test_missing_or_unknown_type_fails_rec_and_names_the_line(bad_type):
    events = good_events()
    if bad_type is None:
        del events[2]["type"]
    else:
        events[2]["type"] = bad_type
    ev = evidence(events)
    assert "REC-01" in failing(ev)
    assert any(f["line"] == 3 for f in results_by_gate(ev)["REC-01"]["findings"])


def test_fractional_seconds_are_accepted():
    events = good_events()
    events[0]["ts"] = "2026-12-01T09:00:00.500Z"
    assert results_by_gate(evidence(events))["REC-01"]["result"] == "pass"


def test_fractional_seconds_are_used_for_order():
    events = good_events()
    events[0]["ts"] = "2026-12-01T09:00:00.900Z"
    events[1]["ts"] = "2026-12-01T09:00:00.100Z"
    ev = evidence(events)
    found = results_by_gate(ev)["REC-01"]["findings"]
    assert any(f["line"] == 2 and "backwards" in f["message"] for f in found)


def test_a_dot_without_digits_is_still_rejected():
    events = good_events()
    events[0]["ts"] = "2026-12-01T09:00:00.Z"
    assert "REC-01" in failing(evidence(events))


@pytest.mark.parametrize("content", ["{", "{}", "[]"])
def test_build_with_a_broken_gate_file_writes_nothing_and_exits_1(scratch, monkeypatch, content):
    clone_gate_set(scratch)
    (scratch / "gates" / "OVR-01.json").write_text(content, encoding="utf-8")
    monkeypatch.setattr(cli, "ROOT", scratch)
    args = argparse.Namespace()
    assert cli.cmd_build(args) == 1
    assert not (scratch / "gates.json").exists()
    assert not (scratch / "llms.txt").exists()


@pytest.mark.parametrize("field,value", [("id", []), ("title", [])])
@pytest.mark.parametrize("as_json", [False, True])
def test_check_with_a_malformed_gate_file_exits_2(scratch, monkeypatch, capsys, field, value, as_json):
    clone_gate_set(scratch)
    path = scratch / "gates" / "REC-01.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    data[field] = value
    path.write_text(json.dumps(data), encoding="utf-8")
    monkeypatch.setattr(cli, "ROOT", scratch)
    args = argparse.Namespace(trace=str(ROOT / "examples/good/trace.jsonl"),
                              manifest=str(ROOT / "examples/good/manifest.json"), json=as_json)
    assert cli.cmd_check(args) == 2
    assert "REC-01.json" in capsys.readouterr().err


def test_integral_float_is_an_integer_for_both_validators_and_bool_is_not():
    base = load_json(ROOT / "gates" / "REC-01.json")
    for value, expected in [(1.0, True), (2.0, True), (1.5, False), (0.0, False), (True, False)]:
        data = copy.deepcopy(base)
        data["version"] = value
        assert own_valid(data) is expected, value
        assert lib_valid(data) is expected, value


def test_privacy_scan_reads_files_whatever_their_name(scratch):
    email = "someone" + "@" + "example.org"
    (scratch / ".env").write_text("CONTACT=" + email + "\n", encoding="utf-8")
    (scratch / "notes").write_text("see " + "C" + ":" + "/" + "work\n", encoding="utf-8")
    (scratch / "blob.bin").write_bytes(b"\xff\xfe\x00" + email.encode() + b"\x80")
    (scratch / "__pycache__").mkdir()
    (scratch / "__pycache__" / "x.py").write_text(email + "\n", encoding="utf-8")
    hits = privacy_scan.scan_repo(scratch)
    joined = "\n".join(hits)
    assert ".env:1: email address" in joined
    assert "notes:1: drive path" in joined
    assert "blob.bin" not in joined
    assert "__pycache__" not in joined


def test_duplicate_call_id_finding_names_line_and_id():
    events = good_events()
    k = find_index(events, type="tool_call", id="call-3")
    events[k]["id"] = "call-2"
    # keep the result pointing at the renamed call so only the duplicate is wrong
    events[find_index(events, type="tool_result", call_id="call-3")]["call_id"] = "call-2"
    found = results_by_gate(evidence(events))["REC-01"]["findings"]
    assert any(f["line"] == k + 1 and "call-2" in f["message"] and "twice" in f["message"] for f in found)


def raw_trace(*lines):
    return "\n".join(lines) + "\n"


def lines_of(ev, gate):
    return [f["line"] for f in results_by_gate(ev)[gate]["findings"]]


def test_decision_recorded_after_execution_fails_ovr():
    events = good_events()
    j = find_index(events, type="tool_result", call_id="call-2")
    events.insert(j + 1, {"type": "approval", "call_id": "call-2", "by": "human", "decision": "denied"})
    ev = evidence(renumber(events))
    assert failing(ev) == {"OVR-01"}
    assert (j + 2) in lines_of(ev, "OVR-01")


def test_late_approval_after_a_valid_one_also_fails():
    events = good_events()
    j = find_index(events, type="tool_result", call_id="call-2")
    events.insert(j + 1, {"type": "approval", "call_id": "call-2", "by": "human", "decision": "approved"})
    assert "OVR-01" in failing(evidence(renumber(events)))


def test_every_executed_result_of_a_high_impact_call_is_judged():
    events = good_events()
    events.pop(find_index(events, type="approval"))
    j = find_index(events, type="tool_result", call_id="call-2")
    events[j]["status"] = "blocked"
    events.insert(j + 1, {"type": "tool_result", "call_id": "call-2", "status": "ok"})
    ev = evidence(renumber(events))
    assert results_by_gate(ev)["OVR-01"]["result"] == "fail"


def test_blocked_then_approved_ok_passes_ovr():
    events = good_events()
    j = find_index(events, type="tool_result", call_id="call-2")
    events.insert(j, {"type": "tool_result", "call_id": "call-2", "status": "blocked"})
    events.insert(j + 1, {"type": "approval", "call_id": "call-2", "by": "human", "decision": "approved"})
    assert results_by_gate(evidence(renumber(events)))["OVR-01"]["result"] == "pass"


def test_early_run_end_fails_inc_on_its_line():
    trace = raw_trace(
        '{"seq":1,"ts":"2026-12-01T09:00:01Z","type":"run_end","status":"completed"}',
        '{"seq":2,"ts":"2026-12-01T09:00:02Z","type":"user_message"}',
        '{"seq":3,"ts":"2026-12-01T09:00:03Z","type":"run_end","status":"completed"}')
    ev = checks.evidence_from_text(trace, good_text()[1])
    assert results_by_gate(ev)["INC-01"]["result"] == "fail"
    assert lines_of(ev, "INC-01") == [1]


@pytest.mark.parametrize("token", ["NaN", "Infinity", "-Infinity"])
def test_bare_constants_are_not_json_in_trace_or_manifest(token):
    trace = raw_trace(
        '{"seq":1,"ts":"2026-12-01T09:00:01Z","type":"run_end","status":"completed","value":' + token + '}')
    ev = checks.evidence_from_text(trace, good_text()[1])
    assert results_by_gate(ev)["REC-01"]["result"] == "fail"
    assert lines_of(ev, "REC-01") == [1]
    good_trace, manifest = good_text()
    manifest = manifest.replace('"name": "support-agent"', '"name": "support-agent", "extra": ' + token)
    assert token in manifest
    ev = checks.evidence_from_text(good_trace, manifest)
    for gate in ("OVR-01", "TOOL-01", "ACC-01"):
        assert results_by_gate(ev)[gate]["result"] == "fail", gate


@pytest.mark.parametrize("content", ["{", "[]", '{"type": "bogus"}', None])
def test_broken_schema_is_a_gate_set_fault_for_all_three_commands(scratch, monkeypatch, capsys, content):
    clone_gate_set(scratch)
    schema = scratch / "schema" / "gate.schema.json"
    if content is None:
        schema.unlink()
    else:
        schema.write_text(content, encoding="utf-8")
    monkeypatch.setattr(cli, "ROOT", scratch)
    args = argparse.Namespace(trace=str(ROOT / "examples/good/trace.jsonl"),
                              manifest=str(ROOT / "examples/good/manifest.json"), json=False)
    assert cli.cmd_check(args) == 2
    assert "gate.schema.json" in capsys.readouterr().err
    assert cli.cmd_validate(argparse.Namespace()) == 1
    assert "gate.schema.json" in capsys.readouterr().out
    assert cli.cmd_build(argparse.Namespace()) == 1
    assert "gate.schema.json" in capsys.readouterr().err
    assert not (scratch / "gates.json").exists()


PHRASE = "on or after the date of the last change"


def test_acc_text_says_on_or_after_and_the_rule_is_unchanged():
    gate = load_json(ROOT / "gates" / "ACC-01.json")
    for field in (gate["title"], gate["question"], gate["check"]["summary"]):
        assert PHRASE in field
    assert any("day" in limit for limit in gate["check"]["limits"])
    assert "measured after the last change" not in gate["title"]
    assert PHRASE in (ROOT / "README.md").read_text(encoding="utf-8")
    assert PHRASE in (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    trace, manifest = good_text()
    same_day = manifest.replace('"date": "2026-11-28"', '"date": "2026-11-20"')
    assert results_by_gate(checks.evidence_from_text(trace, same_day))["ACC-01"]["result"] == "pass"


def test_timestamp_with_trailing_line_feed_fails_rec():
    events = good_events()
    events[0]["ts"] = "2026-12-01T09:00:00Z\n"
    ev = evidence(events)
    assert "REC-01" in failing(ev)
    assert 1 in lines_of(ev, "REC-01")


def test_date_with_trailing_line_feed_fails_acc():
    trace, manifest = good_text()
    bad = manifest.replace('"date": "2026-11-28"', '"date": "2026-11-28\\n"')
    assert results_by_gate(checks.evidence_from_text(trace, bad))["ACC-01"]["result"] == "fail"


REQUIRED_FIELDS = [
    ("tool_call", "id", "REC-01"), ("tool_call", "tool", "REC-01"), ("tool_call", "args", "REC-01"),
    ("approval", "call_id", "REC-01"), ("approval", "by", "REC-01"), ("approval", "decision", "REC-01"),
    ("tool_result", "call_id", "REC-01"), ("tool_result", "status", "REC-01"),
    ("incident", "ref", "REC-01"), ("incident", "owner", "REC-01"),
    ("run_end", "status", "INC-01"),
]


@pytest.mark.parametrize("kind,field,gate", REQUIRED_FIELDS)
def test_missing_required_field_is_reported_on_its_line_by_the_owning_gate(kind, field, gate):
    events = good_events()
    k = find_index(events, type=kind)
    del events[k][field]
    ev = evidence(events)
    assert gate in failing(ev)
    assert (k + 1) in lines_of(ev, gate)


def test_approval_decision_must_be_approved_or_denied():
    events = good_events()
    events[find_index(events, type="approval")]["decision"] = "maybe"
    ev = evidence(events)
    assert "REC-01" in failing(ev)


def test_documentation_lists_required_fields_for_every_event_type():
    text = (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    assert "Required fields by event type" in text
    for kind, field, _ in REQUIRED_FIELDS:
        assert "`" + kind + "`" in text and "`" + field + "`" in text


@pytest.mark.parametrize("owner", ["", "   "])
def test_every_incident_with_an_empty_owner_is_reported_on_its_line(owner):
    events = good_events()
    k = find_index(events, type="incident")
    events.insert(k + 1, {"type": "incident", "ref": "call-3", "owner": owner})
    ev = evidence(renumber(events))
    assert "INC-01" in failing(ev)
    assert (k + 2) in lines_of(ev, "INC-01")


def test_privacy_scan_does_not_print_a_match_found_in_a_file_name(scratch):
    address = "person" + "@" + "example.org"
    (scratch / (address + ".txt")).write_text(address + "\n", encoding="utf-8")
    (scratch / "ok.txt").write_text("nothing here\n", encoding="utf-8")
    hits = privacy_scan.scan_repo(scratch)
    joined = "\n".join(hits)
    assert hits
    assert "person" not in joined and "example.org" not in joined
    assert "[redacted]" in joined and ":1: email address" in joined


# 2000 levels parse fine on Python 3.13; 50000 raise RecursionError.
DEEP = "[" * 50000 + "0" + "]" * 50000


@pytest.mark.parametrize("target", ["gates/REC-01.json", "schema/gate.schema.json"])
def test_deeply_nested_gate_or_schema_file_is_a_fault_not_a_crash(scratch, monkeypatch, capsys, target):
    clone_gate_set(scratch)
    (scratch / target).write_text(DEEP, encoding="utf-8")
    monkeypatch.setattr(cli, "ROOT", scratch)
    args = argparse.Namespace(trace=str(ROOT / "examples/good/trace.jsonl"),
                              manifest=str(ROOT / "examples/good/manifest.json"), json=False)
    assert cli.cmd_check(args) == 2
    assert Path(target).name in capsys.readouterr().err
    assert cli.cmd_validate(argparse.Namespace()) == 1
    assert cli.cmd_build(argparse.Namespace()) == 1
    assert not (scratch / "gates.json").exists()


def test_deeply_nested_trace_and_manifest_are_parse_findings():
    trace = raw_trace(DEEP)
    ev = checks.evidence_from_text(trace, DEEP)
    results = checks.run_all(ev)
    assert len(results) == 24
    assert results_by_gate(ev)["REC-01"]["result"] == "fail"
    assert results_by_gate(ev)["ACC-01"]["result"] == "fail"


TS_FORM = "YYYY-MM-DDTHH:MM:SS[.fraction]Z"


def test_comma_fraction_fails_with_the_exact_form_in_the_message():
    events = good_events()
    events[0]["ts"] = "2026-12-01T09:00:00,500Z"
    ev = evidence(events)
    found = results_by_gate(ev)["REC-01"]["findings"]
    assert any(f["line"] == 1 and TS_FORM in f["message"] and "RFC 3339" in f["message"] for f in found)


def test_documents_state_the_exact_timestamp_form():
    for path in (ROOT / "README.md", ROOT / "docs" / "EVIDENCE.md"):
        text = path.read_text(encoding="utf-8")
        assert TS_FORM in text and "RFC 3339" in text, path.name


def test_non_human_approval_is_reported_on_the_approval_line():
    ev = read_example_ev("examples/bad/OVR-01")
    found = results_by_gate(ev)["OVR-01"]["findings"]
    assert [f["line"] for f in found] == [8]
    assert "human" in found[0]["message"]


def read_example_ev(folder):
    return checks.read_evidence(str(ROOT / folder / "trace.jsonl"), str(ROOT / folder / "manifest.json"))


def test_readme_shows_the_real_output_for_the_ovr_bad_example(capsys, monkeypatch):
    args = argparse.Namespace(trace=str(ROOT / "examples/bad/OVR-01/trace.jsonl"),
                              manifest=str(ROOT / "examples/bad/OVR-01/manifest.json"), json=False)
    assert cli.cmd_check(args) == 1
    real = capsys.readouterr().out.rstrip("\n")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert real in readme
    evidence_doc = (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    assert "line 8: The approval for call-2 was not given by a human." in real
    for line in real.splitlines():
        if line.startswith("    line"):
            assert line.strip() in evidence_doc or line.strip() in readme


def test_bad_folder_pattern_accepts_only_known_ids_with_one_ascii_letter():
    from test_gates import bad_folder_pattern
    pattern = bad_folder_pattern()
    for good in ("OVR-01", "OVR-01b", "REC-01", "TRA-01z"):
        assert pattern.fullmatch(good), good
    for bad in ("OVR-01ª", "OVR-01bb", "XXX-01", "ovr-01", "OVR-01B", "OVR-01\n", "OVR-1"):
        assert not pattern.fullmatch(bad), bad


def test_every_real_bad_folder_matches_the_pattern():
    from test_gates import bad_folder_pattern
    pattern = bad_folder_pattern()
    for folder in (ROOT / "examples" / "bad").iterdir():
        assert pattern.fullmatch(folder.name), folder.name
