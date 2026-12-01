import copy
import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentgates import checks, cli, validate  # noqa: E402

SCHEMA = validate.load_schema(ROOT / "schema" / "gate.schema.json")
GATE_FILES = sorted((ROOT / "gates").glob("*.json"))
GATE_IDS = [p.stem for p in GATE_FILES]

_spec = importlib.util.spec_from_file_location("privacy_scan", ROOT / "tools" / "privacy_scan.py")
privacy_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(privacy_scan)


def load_json(path):
    with open(path, "r", encoding="utf-8") as handle:
        return json.load(handle)


def lib_valid(data):
    return jsonschema.Draft202012Validator(SCHEMA).is_valid(data)


def own_valid(data):
    return validate.validate(data, SCHEMA) == []


def good_events():
    text = (ROOT / "examples" / "good" / "trace.jsonl").read_text(encoding="utf-8")
    return [json.loads(line) for line in text.splitlines() if line.strip()]


def good_manifest():
    return load_json(ROOT / "examples" / "good" / "manifest.json")


def renumber(events):
    """Give events seq 1..n and rising times."""
    out = copy.deepcopy(events)
    for i, event in enumerate(out):
        event["seq"] = i + 1
        event["ts"] = "2026-12-01T09:00:%02dZ" % i
    return out


def evidence(events, manifest=None):
    trace_text = "\n".join(json.dumps(e) for e in events) + "\n"
    manifest_text = json.dumps(good_manifest() if manifest is None else manifest)
    return checks.evidence_from_text(trace_text, manifest_text)


def results_by_gate(ev):
    return {r["gate"]: r for r in checks.run_all(ev)}


def failing(ev):
    return {gate for gate, r in results_by_gate(ev).items() if r["result"] == "fail"}


def find_index(events, **fields):
    for i, event in enumerate(events):
        if all(event.get(k) == v for k, v in fields.items()):
            return i
    raise AssertionError("event not found")


@pytest.mark.parametrize("path", GATE_FILES, ids=GATE_IDS)
def test_gate_files_validate_with_both_validators(path):
    data = load_json(path)
    assert own_valid(data)
    assert lib_valid(data)


def test_the_schema_itself_is_valid_draft_2020_12():
    jsonschema.Draft202012Validator.check_schema(SCHEMA)


def _mutants():
    base = load_json(ROOT / "gates" / "REC-01.json")
    out = {}

    m = copy.deepcopy(base)
    del m["check"]["limits"]
    out["missing check.limits"] = m

    m = copy.deepcopy(base)
    m["extra_field"] = "x"
    out["unknown extra field"] = m

    m = copy.deepcopy(base)
    m["sources"][0]["extra"] = 1
    out["unknown field inside a source"] = m

    m = copy.deepcopy(base)
    m["check"]["limits"] = []
    out["empty limits"] = m

    m = copy.deepcopy(base)
    m["sources"] = []
    out["no sources"] = m

    m = copy.deepcopy(base)
    m["id"] = "rec-1"
    out["bad id"] = m

    m = copy.deepcopy(base)
    m["version"] = 0
    out["version below 1"] = m

    m = copy.deepcopy(base)
    m["version"] = True
    out["version is a boolean"] = m

    m = copy.deepcopy(base)
    m["status"] = "final"
    out["bad status"] = m

    m = copy.deepcopy(base)
    m["group"] = "other"
    out["bad group"] = m

    m = copy.deepcopy(base)
    m["question"] = "Is this a statement."
    out["question without a question mark"] = m

    m = copy.deepcopy(base)
    m["evidence"]["needs"] = ["trace", "video"]
    out["unknown evidence kind"] = m

    m = copy.deepcopy(base)
    m["review"]["law_checked"] = "no"
    out["law_checked is text"] = m
    return out


@pytest.mark.parametrize("name", sorted(_mutants()))
def test_planted_bad_gate_files_are_rejected_by_both_validators(name):
    data = _mutants()[name]
    assert not own_valid(data)
    assert not lib_valid(data)


def test_every_gate_has_a_check_and_a_bad_example_and_no_check_is_orphaned():
    assert len(GATE_IDS) == 24
    assert set(checks.CHECKS) == set(GATE_IDS)
    for gate_id in GATE_IDS:
        folder = ROOT / "examples" / "bad" / gate_id
        assert (folder / "trace.jsonl").is_file(), gate_id
        assert (folder / "manifest.json").is_file(), gate_id
        assert (folder / "WHY.txt").is_file(), gate_id
        assert load_json(ROOT / "gates" / (gate_id + ".json"))["examples"]["bad"] == "examples/bad/" + gate_id


def test_validate_command_logic_finds_no_fault():
    assert cli.validate_repo(ROOT) == []


def test_every_checked_source_has_the_four_fields_and_the_planted_one_fails_validation():
    needed = ("relation", "checked_against", "checked_on", "checked_by")
    for path in GATE_FILES:
        for source in load_json(path)["sources"]:
            if source["checked"] is True:
                assert all(key in source for key in needed), path.name
                assert all(url.startswith("https://") and " " not in url for url in source["checked_against"])
            else:
                assert "checked_on" not in source, path.name
    data = load_json(GATE_FILES[0])
    data["sources"][0]["checked"] = True
    for key in needed:
        data["sources"][0].pop(key, None)
    assert own_valid(data) and lib_valid(data)  # the schema allows it ...
    assert len(cli.source_faults(data)) == 1  # ... validate does not
    assert "lacks relation, checked_against, checked_on, checked_by" in cli.source_faults(data)[0]
    for key in ("relation", "checked_against", "checked_on", "checked_by"):
        data["sources"][0].update(relation="direct", checked_against=["https://example.org/a"],
                                  checked_on="2026-12-01", checked_by="x")
        del data["sources"][0][key]
        assert cli.source_faults(data), key


def test_validate_rejects_a_gate_set_with_a_planted_checked_source_without_urls(tmp_path_factory=None):
    base = ROOT / "tests" / "_scratch_sources"
    if base.exists():
        shutil.rmtree(base)
    try:
        for name in ("schema", "gates", "examples", "law"):
            shutil.copytree(ROOT / name, base / name)
        path = base / "gates" / "REC-01.json"
        data = load_json(path)
        data["sources"][0].update(checked=True, relation="direct", checked_on="2026-12-01", checked_by="x")
        data["sources"][0].pop("checked_against", None)
        path.write_text(json.dumps(data), encoding="utf-8")
        faults = cli.validate_repo(base)
        assert any("REC-01.json" in f and "checked_against" in f for f in faults)
        data["sources"][0]["checked_against"] = ["https://example.org/a"]
        path.write_text(json.dumps(data), encoding="utf-8")
        assert cli.validate_repo(base) == []
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_law_dates_file_is_valid_and_a_broken_one_is_a_fault():
    assert cli.law_faults(ROOT) == []
    base = ROOT / "tests" / "_scratch_law"
    if base.exists():
        shutil.rmtree(base)
    try:
        (base / "law").mkdir(parents=True)
        (base / "law" / "dates.json").write_text('[{"topic": "x", "date": "2026-13", "source_url": "http://a"}]', encoding="utf-8")
        faults = cli.law_faults(base)
        assert any("date is not" in f for f in faults) and any("source_url" in f for f in faults) and any("checked_on" in f for f in faults)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def read_example(folder):
    return checks.read_evidence(str(ROOT / folder / "trace.jsonl"), str(ROOT / folder / "manifest.json"))


def test_good_example_passes_or_is_not_applicable_on_all_24():
    results = results_by_gate(read_example("examples/good"))
    assert set(results) == set(GATE_IDS)
    for gate, r in results.items():
        assert r["result"] in ("pass", "not_applicable"), (gate, r)
    assert [g for g, r in results.items() if r["result"] == "pass"] == sorted(GATE_IDS)


def bad_folder_pattern():
    """The naming rule: a known gate id, then at most one ASCII lower-case letter."""
    ids = "|".join(re.escape(gate_id) for gate_id in sorted(GATE_IDS))
    return re.compile("(" + ids + ")([a-z])?", re.ASCII)


def bad_folders():
    """Folder names in examples/bad, and the gate each one belongs to (None if the name is wrong)."""
    out = []
    for folder in sorted((ROOT / "examples" / "bad").iterdir()):
        match = bad_folder_pattern().fullmatch(folder.name)
        out.append((folder.name, match.group(1) if match else None))
    return out


def test_every_bad_folder_is_named_for_a_gate_id_with_an_optional_letter():
    folders = bad_folders()
    for name, gate in folders:
        assert gate is not None, name
    assert {gate for _, gate in folders} == set(GATE_IDS)


@pytest.mark.parametrize("folder,gate_id", bad_folders())
def test_each_bad_example_fails_only_its_own_gate(folder, gate_id):
    results = results_by_gate(read_example("examples/bad/" + folder))
    assert results[gate_id]["result"] == "fail"
    assert results[gate_id]["findings"]
    for other, r in results.items():
        if other != gate_id:
            assert r["result"] in ("pass", "not_applicable"), (gate_id, other, r)


def assert_all_results_well_formed(results):
    assert len(results) == 24
    for r in results:
        assert r["result"] in ("pass", "fail", "not_applicable")
        if r["result"] == "fail":
            assert r["findings"]
        for f in r["findings"]:
            assert set(f) == {"line", "message"}
            assert f["line"] is None or isinstance(f["line"], int)
            assert isinstance(f["message"], str) and f["message"]


def test_broken_json_line_fails_with_a_finding_and_a_line_number():
    lines = [json.dumps(e) for e in good_events()]
    lines[3] = "{this is not json"
    ev = checks.evidence_from_text("\n".join(lines) + "\n", json.dumps(good_manifest()))
    results = checks.run_all(ev)
    assert_all_results_well_formed(results)
    rec = [r for r in results if r["gate"] == "REC-01"][0]
    assert rec["result"] == "fail"
    assert rec["findings"][0]["line"] == 4


def test_empty_trace_fails_rec_and_inc_with_findings():
    ev = checks.evidence_from_text("", json.dumps(good_manifest()))
    results = checks.run_all(ev)
    assert_all_results_well_formed(results)
    by = {r["gate"]: r for r in results}
    assert by["REC-01"]["result"] == "fail"
    assert by["INC-01"]["result"] == "fail"


def test_manifest_that_is_a_list_fails_the_gates_that_need_it():
    trace_text = "\n".join(json.dumps(e) for e in good_events()) + "\n"
    ev = checks.evidence_from_text(trace_text, "[]")
    results = checks.run_all(ev)
    assert_all_results_well_formed(results)
    by = {r["gate"]: r for r in results}
    for gate in ("OVR-01", "TOOL-01", "ACC-01"):
        assert by[gate]["result"] == "fail", gate


def test_wrong_types_never_raise():
    events = good_events()
    events[4]["id"] = ["not", "a", "string"]
    events[4]["args"] = "text"
    events[5]["call_id"] = {"x": 1}
    events[6]["tool"] = 12
    events[8]["status"] = None
    manifest = good_manifest()
    manifest["tools"] = "nothing"
    manifest["evaluation"] = {"n": "many"}
    assert_all_results_well_formed(checks.run_all(evidence(events, manifest)))
    manifest = good_manifest()
    manifest["tools"] = [None, {"name": "x", "impact": "low", "args": []}]
    assert_all_results_well_formed(checks.run_all(evidence(good_events(), manifest)))


def test_non_object_event_line_fails_and_missing_files_fail():
    ev = checks.evidence_from_text("[1, 2]\n", json.dumps(good_manifest()))
    assert_all_results_well_formed(checks.run_all(ev))
    assert results_by_gate(ev)["REC-01"]["result"] == "fail"
    missing = checks.read_evidence("no_such_folder/trace.jsonl", "no_such_folder/manifest.json")
    results = checks.run_all(missing)
    assert_all_results_well_formed(results)
    assert {r["gate"] for r in results if r["result"] == "fail"} >= {"REC-01", "OVR-01", "TOOL-01", "ACC-01"}


def test_approval_after_the_result_fails_ovr():
    events = good_events()
    i = find_index(events, type="approval")
    events[i], events[i + 1] = events[i + 1], events[i]
    ev = evidence(renumber(events))
    assert "OVR-01" in failing(ev)


def test_denied_call_that_still_ran_fails_ovr():
    events = good_events()
    events[find_index(events, type="approval")]["decision"] = "denied"
    assert "OVR-01" in failing(evidence(events))


def test_denied_call_that_was_blocked_is_respected():
    events = good_events()
    events[find_index(events, type="approval")]["decision"] = "denied"
    events[find_index(events, type="tool_result", call_id="call-2")]["status"] = "blocked"
    ev = evidence(events)
    assert results_by_gate(ev)["OVR-01"]["result"] == "pass"


def test_duplicated_call_id_fails_rec():
    events = good_events()
    k = find_index(events, type="tool_call", id="call-3")
    events[k]["id"] = "call-2"
    found = results_by_gate(evidence(events))["REC-01"]["findings"]
    assert any(f["line"] == k + 1 and "call-2" in f["message"] and "twice" in f["message"]
               for f in found)


def test_timestamp_that_goes_backwards_fails_rec():
    events = good_events()
    events[8]["ts"] = "2026-12-01T08:00:00Z"
    assert "REC-01" in failing(evidence(events))


def test_undeclared_argument_fails_tool():
    events = good_events()
    events[find_index(events, type="tool_call", id="call-1")]["args"]["debug"] = True
    assert "TOOL-01" in failing(evidence(events))


def test_missing_required_argument_fails_tool():
    events = good_events()
    del events[find_index(events, type="tool_call", id="call-1")]["args"]["order_id"]
    assert "TOOL-01" in failing(evidence(events))


def test_n_below_min_n_fails_acc():
    manifest = good_manifest()
    manifest["evaluation"]["n"] = 50
    assert "ACC-01" in failing(evidence(good_events(), manifest))


def test_result_below_threshold_fails_acc_and_lower_is_better_flips_it():
    manifest = good_manifest()
    manifest["evaluation"]["result"] = 0.80
    assert "ACC-01" in failing(evidence(good_events(), manifest))
    manifest["evaluation"]["higher_is_better"] = False
    assert results_by_gate(evidence(good_events(), manifest))["ACC-01"]["result"] == "pass"


def test_second_session_without_disclosure_fails_tra():
    events = good_events()
    end = events.pop()
    events += [{"type": "session_start"}, {"type": "user_message"}, {"type": "assistant_message"}, end]
    assert "TRA-01" in failing(evidence(renumber(events)))


def test_trace_without_run_end_fails_inc():
    events = good_events()[:-1]
    assert "INC-01" in failing(evidence(events))


def test_incident_with_empty_owner_fails_inc():
    events = good_events()
    events[find_index(events, type="incident")]["owner"] = "  "
    assert "INC-01" in failing(evidence(events))


def test_not_applicable_cases():
    events = [e for e in good_events() if e["type"] in ("session_start", "user_message", "run_end")]
    by = results_by_gate(evidence(renumber(events)))
    assert by["OVR-01"]["result"] == "not_applicable"
    assert by["TOOL-01"]["result"] == "not_applicable"
    assert by["TRA-01"]["result"] == "not_applicable"
    assert by["REC-01"]["result"] == "pass"
    assert by["INC-01"]["result"] == "pass"


def test_gates_json_and_llms_txt_are_up_to_date():
    bundle, index = cli.build_outputs(ROOT)
    assert (ROOT / "gates.json").read_bytes().decode("utf-8") == bundle
    assert (ROOT / "llms.txt").read_bytes().decode("utf-8") == index
    data = json.loads(bundle)
    assert data["version"] == 1
    ids = [g["id"] for g in data["gates"]]
    assert ids == sorted(ids) and len(ids) == 24


def test_privacy_scan_passes_on_the_repo():
    assert privacy_scan.scan_repo(ROOT) == []


def test_privacy_scan_catches_planted_text():
    email = "someone" + "@" + "example.org"
    drive = "C" + ":" + "/" + "work/notes.txt"
    home = "/" + "Users" + "/" + "someone/file"
    key = "sk" + "-" + "a" * 24
    assert privacy_scan.scan_text("contact " + email + " today", "x")
    assert privacy_scan.scan_text("open " + drive, "x")
    assert privacy_scan.scan_text("open " + home, "x")
    assert privacy_scan.scan_text("token " + key, "x")
    assert privacy_scan.scan_text("a plain line with a time 09:00:00Z and a link https" + "://example.org/", "x") == []
