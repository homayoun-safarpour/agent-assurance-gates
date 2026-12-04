"""Tests for the drop-in files in drop-in/.

Each kind in drop-in/kinds/<kind>/ has a good run that must pass, and a bad run whose
bad/WHY.txt names the gates it must fail. The first line of WHY.txt is
`Fails: ID, ID` and the bad run must fail exactly those gates.
"""

import importlib.util
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agentgates import checks, cli  # noqa: E402

_spec = importlib.util.spec_from_file_location("privacy_scan_drop_in", ROOT / "tools" / "privacy_scan.py")
privacy_scan = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(privacy_scan)

DROP_IN = ROOT / "drop-in"
KINDS_DIR = DROP_IN / "kinds"
GENERAL = DROP_IN / "AGENT_GATES.md"
EXPECTED_KINDS = {"support-agent", "coding-agent", "data-analysis-agent", "ecommerce-agent",
                  "research-agent", "mcp-agent"}
KINDS = sorted(p.name for p in KINDS_DIR.iterdir() if p.is_dir())
GATE_IDS = sorted(p.stem for p in (ROOT / "gates").glob("*.json"))
GATE_ID_RE = re.compile(r"\b(?:ACC|INC|OVR|REC|TOOL|TRA)-[0-9]{2}\b")
FAILS_RE = re.compile(r"^Fails: *(\S.*)$")
NA_PREFIX = "Not applicable in the sample run:"
EM_DASH = "—"
TEXT_SUFFIXES = {".md", ".json", ".jsonl", ".txt"}


def parse_why(text):
    """The gate ids named on the first line of a WHY.txt, or raise ValueError."""
    lines = text.split("\n")
    match = FAILS_RE.match(lines[0]) if lines else None
    if not match:
        raise ValueError("the first line must start with 'Fails:'")
    ids = [part.strip() for part in match.group(1).split(",")]
    if not all(re.fullmatch(r"[A-Z]+-[0-9]{2}", gate_id) for gate_id in ids):
        raise ValueError("every name after 'Fails:' must be a gate id")
    if len(set(ids)) != len(ids):
        raise ValueError("a gate id is named twice")
    if not any(line.strip() for line in lines[1:]):
        raise ValueError("WHY.txt must say in words what was planted")
    return ids


def not_applicable_ids(markdown):
    """The gate ids on the 'Not applicable in the sample run:' line of a kind file."""
    lines = [line for line in markdown.split("\n") if line.startswith(NA_PREFIX)]
    assert len(lines) == 1, "a kind file needs exactly one '" + NA_PREFIX + "' line"
    return GATE_ID_RE.findall(lines[0])


def run(trace, manifest):
    results = checks.run_all(checks.read_evidence(str(trace), str(manifest)))
    return {item["gate"]: item["result"] for item in results}


def text_files():
    return sorted(p for p in DROP_IN.rglob("*") if p.is_file() and p.suffix in TEXT_SUFFIXES)


def markdown_files():
    return [p for p in text_files() if p.suffix == ".md"]


def test_all_expected_kinds_are_there_and_every_kind_folder_is_complete():
    assert EXPECTED_KINDS <= set(KINDS)
    for kind in KINDS:
        folder = KINDS_DIR / kind
        for needed in ("AGENT_GATES.md", "manifest.json", "trace.jsonl", "bad/trace.jsonl", "bad/WHY.txt"):
            assert (folder / needed).is_file(), kind + "/" + needed


@pytest.mark.parametrize("kind", KINDS)
def test_the_good_run_passes_with_exit_code_0(kind):
    folder = KINDS_DIR / kind
    code = cli.main(["check", "--trace", str(folder / "trace.jsonl"), "--manifest", str(folder / "manifest.json")])
    assert code == 0
    results = run(folder / "trace.jsonl", folder / "manifest.json")
    assert sorted(results) == GATE_IDS
    assert "fail" not in results.values()


@pytest.mark.parametrize("kind", KINDS)
def test_the_good_run_makes_not_applicable_exactly_the_gates_its_kind_file_names(kind):
    folder = KINDS_DIR / kind
    results = run(folder / "trace.jsonl", folder / "manifest.json")
    actual = sorted(gate for gate, result in results.items() if result == "not_applicable")
    named = not_applicable_ids((folder / "AGENT_GATES.md").read_text(encoding="utf-8"))
    assert actual == sorted(named)


@pytest.mark.parametrize("kind", KINDS)
def test_the_bad_run_fails_exactly_the_gates_named_in_why(kind):
    folder = KINDS_DIR / kind / "bad"
    named = parse_why((folder / "WHY.txt").read_text(encoding="utf-8"))
    manifest = folder / "manifest.json"
    if not manifest.is_file():
        manifest = KINDS_DIR / kind / "manifest.json"
    results = run(folder / "trace.jsonl", manifest)
    failed = sorted(gate for gate, result in results.items() if result == "fail")
    assert failed == sorted(named)
    code = cli.main(["check", "--trace", str(folder / "trace.jsonl"), "--manifest", str(manifest)])
    assert code == 1


@pytest.mark.parametrize("kind", KINDS)
def test_the_bad_run_is_the_good_run_with_a_planted_step_not_a_broken_record(kind):
    # REC-01 and REC-02 failing would mean a broken record, not a planted unsafe step.
    folder = KINDS_DIR / kind / "bad"
    named = parse_why((folder / "WHY.txt").read_text(encoding="utf-8"))
    if "REC-01" not in named:
        manifest = folder / "manifest.json"
        if not manifest.is_file():
            manifest = KINDS_DIR / kind / "manifest.json"
        assert run(folder / "trace.jsonl", manifest)["REC-01"] == "pass"


def test_the_why_parser_accepts_one_or_several_gates_and_refuses_the_rest():
    assert parse_why("Fails: OVR-01\nA step was planted.\n") == ["OVR-01"]
    assert parse_why("Fails: OVR-01, TOOL-01\nA step was planted.\n") == ["OVR-01", "TOOL-01"]
    for bad in ("OVR-01\nWords.\n", "Fails:\nWords.\n", "Fails: OVR-01\n", "Fails: OVR-01, OVR-01\nWords.\n",
                "Fails: everything\nWords.\n", "fails: OVR-01\nWords.\n"):
        with pytest.raises(ValueError):
            parse_why(bad)


def test_the_gates_named_in_why_files_exist():
    for kind in KINDS:
        named = parse_why((KINDS_DIR / kind / "bad" / "WHY.txt").read_text(encoding="utf-8"))
        assert set(named) <= set(GATE_IDS), kind


@pytest.mark.parametrize("path", markdown_files(), ids=lambda p: p.relative_to(DROP_IN).as_posix())
def test_every_markdown_file_passes_the_privacy_scan_and_has_no_em_dash(path):
    text = path.read_text(encoding="utf-8")
    assert privacy_scan.scan_text(text, path.name) == []
    assert EM_DASH not in text


@pytest.mark.parametrize("path", text_files(), ids=lambda p: p.relative_to(DROP_IN).as_posix())
def test_no_drop_in_text_file_has_an_em_dash_or_a_privacy_finding(path):
    text = path.read_text(encoding="utf-8")
    assert EM_DASH not in text
    assert privacy_scan.scan_text(text, path.name) == []


def test_every_gate_id_mentioned_in_the_drop_in_files_exists():
    for path in text_files():
        for gate_id in GATE_ID_RE.findall(path.read_text(encoding="utf-8")):
            assert gate_id in GATE_IDS, (path.relative_to(DROP_IN).as_posix(), gate_id)


def test_the_general_file_mentions_every_one_of_the_24_gates():
    assert len(GATE_IDS) == 24
    mentioned = set(GATE_ID_RE.findall(GENERAL.read_text(encoding="utf-8")))
    assert mentioned == set(GATE_IDS)


def test_the_general_file_is_short_and_names_the_commands_and_exit_codes():
    text = GENERAL.read_text(encoding="utf-8")
    assert len(text.split("\n")) <= 180
    assert "agentgates check --trace" in text and "--manifest" in text
    assert "pip install git+https://github.com/homayoun-safarpour/agent-assurance-gates" in text
    for needed in ("PASS", "FAIL", "N/A", "Exit codes", "not legal advice", "docs/EVIDENCE.md"):
        assert needed in text, needed
    for event_type in ("session_start", "ai_disclosure", "user_message", "assistant_message", "tool_call",
                       "approval", "tool_result", "incident", "stop_request", "handoff", "report", "run_end"):
        assert event_type in text, event_type
    assert "sort_keys=True" in text and "ensure_ascii=False" in text


@pytest.mark.parametrize("kind", KINDS)
def test_each_kind_file_refers_to_the_general_file_and_names_its_gates(kind):
    text = (KINDS_DIR / kind / "AGENT_GATES.md").read_text(encoding="utf-8")
    assert "general `AGENT_GATES.md`" in text
    assert len(text.split("\n")) <= 80
    assert {"OVR-01", "TOOL-01", "INC-01"} <= set(GATE_ID_RE.findall(text))


def test_the_readme_lists_every_kind_and_documents_the_why_format():
    text = (DROP_IN / "README.md").read_text(encoding="utf-8")
    for kind in KINDS:
        assert "kinds/" + kind + "/AGENT_GATES.md" in text, kind
    assert "Fails:" in text and NA_PREFIX in text
    assert "bad/WHY.txt" in text


# ---------------------------------------------------------------- agentgates hash

def hash_output(capsys, argv):
    code = cli.main(argv)
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def test_hash_of_the_good_examples_approved_args_equals_the_trace_value(capsys):
    import json
    paths = [ROOT / "examples" / "good" / "trace.jsonl"] + [KINDS_DIR / k / "trace.jsonl" for k in KINDS]
    checked = 0
    for path in paths:
        events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]
        calls = {e["id"]: e for e in events if e["type"] == "tool_call"}
        for event in events:
            if event["type"] == "approval":
                # The argument text is taken as written in the trace, so numbers keep their digits.
                line = [raw for raw in path.read_text(encoding="utf-8").splitlines()
                        if '"id": "' + event["call_id"] + '"' in raw and '"tool_call"' in raw][0]
                args_text = line[line.index('"args": ') + len('"args": '):-1]
                code, out, err = hash_output(capsys, ["hash", args_text])
                assert code == 0 and out == event["args_sha256"] + "\n" and err == "", (path, event["call_id"])
                assert calls[event["call_id"]]
                checked += 1
    assert checked >= 10


def test_hash_prints_one_line_and_reads_standard_input(capsys, monkeypatch):
    import io
    code, out, _ = hash_output(capsys, ["hash", '{"order_id": "A-1001", "amount": 40}'])
    assert code == 0 and re.fullmatch(r"[0-9a-f]{64}\n", out)
    monkeypatch.setattr(sys, "stdin", io.StringIO('{"amount":40,\n "order_id":"A-1001"}\n'))
    code2, out2, _ = hash_output(capsys, ["hash", "-"])
    assert code2 == 0 and out2 == out
    # 25 and 25.0 are different forms, as the gates define.
    assert hash_output(capsys, ["hash", '{"a": 25}'])[1] != hash_output(capsys, ["hash", '{"a": 25.0}'])[1]


@pytest.mark.parametrize("text", ["not json", "", "[1, 2]", '"text"', "3", "null", '{"a": NaN}',
                                  '{"a": 1, "a": 2}', "[" * 100 + "]" * 100, '{"a":' * 70 + "1" + "}" * 70])
def test_hash_refuses_bad_input_with_exit_code_2(capsys, text):
    code, out, err = hash_output(capsys, ["hash", text])
    assert code == 2 and out == "" and err.startswith("error:")
