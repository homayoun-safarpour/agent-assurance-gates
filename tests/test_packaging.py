"""Package data, the packaged-mode fallback and the --only option."""

import ast
import json
import shutil
from pathlib import Path

import pytest

from agentgates import cli

ROOT = Path(__file__).resolve().parent.parent
GOOD = ["--trace", str(ROOT / "examples/good/trace.jsonl"), "--manifest", str(ROOT / "examples/good/manifest.json")]


def bad(gate_id):
    folder = ROOT / "examples" / "bad" / gate_id
    return ["--trace", str(folder / "trace.jsonl"), "--manifest", str(folder / "manifest.json")]


def test_package_data_is_up_to_date():
    bundle, _ = cli.build_outputs(ROOT)
    assert (ROOT / "agentgates/data/gates.json").read_bytes().decode("utf-8") == bundle
    assert (ROOT / "agentgates/data/gate.schema.json").read_bytes() == (ROOT / "schema/gate.schema.json").read_bytes()


def test_packaged_gate_set_is_sound():
    assert cli.validate_bundle(cli.DATA_DIR) == []


def test_packaged_gate_set_with_a_missing_file_is_a_fault():
    base = ROOT / "tests" / "_scratch_pkg_missing"
    try:
        base.mkdir()
        assert cli.validate_bundle(base)
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_check_uses_packaged_data_outside_a_checkout(monkeypatch, capsys):
    base = ROOT / "tests" / "_scratch_pkg_outside"
    try:
        base.mkdir()
        monkeypatch.setattr(cli, "ROOT", base)
        assert not cli.in_repo()
        assert cli.main(["check"] + GOOD) == 0
        out = capsys.readouterr().out
        assert "PASS  OVR-01  A human approved every high-impact action before it ran" in out
        assert cli.main(["check"] + bad("OVR-01")) == 1
        assert "FAIL  OVR-01" in capsys.readouterr().out
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_check_with_broken_packaged_data_exits_2(monkeypatch, capsys):
    base = ROOT / "tests" / "_scratch_pkg_broken"
    try:
        base.mkdir()
        monkeypatch.setattr(cli, "ROOT", base)
        monkeypatch.setattr(cli, "DATA_DIR", base)
        assert cli.main(["check"] + GOOD) == 2
        assert "gate set is broken" in capsys.readouterr().err
    finally:
        shutil.rmtree(base, ignore_errors=True)


def test_only_lets_the_chosen_gates_decide(capsys):
    assert cli.main(["check"] + bad("TOOL-01")) == 1
    capsys.readouterr()
    assert cli.main(["check", "--only", "OVR-01"] + bad("TOOL-01")) == 0
    out = capsys.readouterr().out
    assert "FAIL  TOOL-01" in out  # still reported
    assert "Exit code decided by: OVR-01" in out
    assert cli.main(["check", "--only", "OVR-01, TOOL-01"] + bad("TOOL-01")) == 1
    assert cli.main(["check", "--only", "TOOL-01"] + GOOD) == 0


def test_only_empty_means_all(capsys):
    assert cli.main(["check", "--only", ""] + bad("TOOL-01")) == 1


@pytest.mark.parametrize("value", ["NOPE-01", "OVR-01,NOPE-01", "ovr-01"])
def test_only_with_an_unknown_id_is_an_error(capsys, value):
    assert cli.main(["check", "--only", value] + GOOD) == 2
    captured = capsys.readouterr()
    assert "unknown gate id" in captured.err
    assert captured.out == ""


def test_only_in_json_output_lists_the_enforced_gates(capsys):
    assert cli.main(["check", "--json", "--only", "OVR-01"] + bad("TOOL-01")) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["enforced"] == ["OVR-01"]
    assert len(data["results"]) == 24


def test_all_python_files_parse_as_python_3_10():
    for path in ROOT.rglob("*.py"):
        parts = path.relative_to(ROOT).parts
        if any(p == "_pkgtest" or p.startswith("_scratch") for p in parts[:-1]):
            continue
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path), feature_version=(3, 10))
