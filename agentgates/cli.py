"""Command line: validate, check, build."""

import argparse
import json
import os
import re
import sys
from decimal import Decimal
from pathlib import Path

from . import checks, validate
from .textsafe import clean

ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = ROOT / "schema" / "gate.schema.json"
GATES_DIR = ROOT / "gates"
DATA_DIR = Path(__file__).resolve().parent / "data"
DATA_FILES = ("gates.json", "gate.schema.json")

LABELS = {"pass": "PASS", "fail": "FAIL", "not_applicable": "N/A "}


def load_gate_files(root=ROOT):
    """Return a list of (path, data, error). data is None when the file cannot be read."""
    out = []
    for path in sorted((Path(root) / "gates").glob("*.json")):
        try:
            with open(path, "r", encoding="utf-8") as handle:
                out.append((path, json.load(handle), None))
        except (OSError, ValueError, RecursionError) as exc:
            out.append((path, None, "cannot read the file (" + type(exc).__name__ + ")"))
    return out


CHECKED_FIELDS = ("relation", "checked_against", "checked_on", "checked_by")
LAW_FIELDS = ("topic", "date", "source_url", "checked_on", "checked_by")


def source_faults(data):
    """A source marked as checked must say how it relates, what it was checked against, when and by whom."""
    out = []
    sources = data.get("sources") if isinstance(data, dict) else None
    if not isinstance(sources, list):
        return out
    for index, source in enumerate(sources):
        if isinstance(source, dict) and source.get("checked") is True:
            missing = [key for key in CHECKED_FIELDS if key not in source]
            if missing:
                out.append("sources[" + str(index) + "] is marked as checked but lacks " + ", ".join(missing))
    return out


def law_faults(root):
    """Faults in law/dates.json, if the file exists."""
    path = Path(root) / "law" / "dates.json"
    if not path.is_file():
        return []
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError, RecursionError) as exc:
        return ["law/dates.json: cannot read the file (" + type(exc).__name__ + ")"]
    if not isinstance(data, list) or not data:
        return ["law/dates.json: must be a non-empty list"]
    out = []
    for index, entry in enumerate(data):
        if not isinstance(entry, dict):
            out.append("law/dates.json[" + str(index) + "]: not an object")
            continue
        for key in LAW_FIELDS:
            if not isinstance(entry.get(key), str) or not entry[key].strip():
                out.append("law/dates.json[" + str(index) + "]: " + key + " is missing or is not text")
        for key in ("date", "checked_on"):
            if isinstance(entry.get(key), str) and not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", entry[key]):
                out.append("law/dates.json[" + str(index) + "]: " + key + " is not a YYYY-MM-DD date")
        url = entry.get("source_url")
        if isinstance(url, str) and not re.fullmatch(r"https://\S+", url):
            out.append("law/dates.json[" + str(index) + "]: source_url is not an https address")
    return out


def validate_repo(root=ROOT):
    """Return a list of fault messages. An empty list means the repository is sound."""
    root = Path(root)
    faults = []
    try:
        schema = validate.load_schema(root / "schema" / "gate.schema.json")
        if not isinstance(schema, dict):
            raise ValueError("the schema is not a JSON object")
        validate.validate({}, schema)  # shows at once if the schema cannot be used
    except (OSError, ValueError, RecursionError, TypeError, AttributeError, re.error) as exc:
        return ["schema/gate.schema.json: the schema cannot be used (" + type(exc).__name__ + ")"]
    seen = set()
    for path, data, error in load_gate_files(root):
        name = path.name
        if error:
            faults.append(name + ": " + error)
            continue
        try:
            for message in validate.validate(data, schema):
                faults.append(name + ": " + message)
        except (ValueError, RecursionError, TypeError, AttributeError, re.error) as exc:
            faults.append("schema/gate.schema.json: the schema cannot be used (" + type(exc).__name__ + ")")
            return faults
        faults.extend(name + ": " + m for m in source_faults(data))
        gate_id = data.get("id") if isinstance(data, dict) else None
        if gate_id != path.stem:
            faults.append(name + ": the id does not match the file name")
        if isinstance(gate_id, str):
            seen.add(gate_id)
            if gate_id not in checks.CHECKS:
                faults.append(name + ": there is no check for " + gate_id + " in CHECKS")
        examples = data.get("examples") if isinstance(data, dict) else None
        if isinstance(examples, dict):
            for key in ("good", "bad"):
                folder = examples.get(key)
                if not isinstance(folder, str) or not (root / folder).is_dir():
                    faults.append(name + ": the " + key + " example folder does not exist")
                    continue
                for needed in ("trace.jsonl", "manifest.json"):
                    if not (root / folder / needed).is_file():
                        faults.append(name + ": " + folder + " has no " + needed)
    for gate_id in sorted(set(checks.CHECKS) - seen):
        faults.append("CHECKS has " + gate_id + " but there is no gate file for it")
    faults.extend(law_faults(root))
    return faults


def in_repo(root=None):
    """True when root (default ROOT) is a checkout of this repository, with gates/ and schema/ folders."""
    root = Path(ROOT if root is None else root)
    return (root / "gates").is_dir() and (root / "schema").is_dir()


def validate_bundle(data_dir=DATA_DIR):
    """Faults in the packaged gate set (gates.json and the schema). Example folders and law dates are not part of it."""
    data_dir = Path(data_dir)
    try:
        schema = validate.load_schema(data_dir / "gate.schema.json")
        if not isinstance(schema, dict):
            raise ValueError("the schema is not a JSON object")
        validate.validate({}, schema)
    except (OSError, ValueError, RecursionError, TypeError, AttributeError, re.error) as exc:
        return ["gate.schema.json: the packaged schema cannot be used (" + type(exc).__name__ + ")"]
    try:
        with open(data_dir / "gates.json", "r", encoding="utf-8") as handle:
            bundle = json.load(handle)
        gates = bundle["gates"]
        if not isinstance(gates, list) or not gates:
            raise ValueError("no gates")
    except (OSError, ValueError, RecursionError, KeyError, TypeError) as exc:
        return ["gates.json: the packaged gate set cannot be read (" + type(exc).__name__ + ")"]
    faults = []
    seen = set()
    for gate in gates:
        gate_id = gate.get("id") if isinstance(gate, dict) else None
        name = str(gate_id) + ".json"
        try:
            for message in validate.validate(gate, schema):
                faults.append(name + ": " + message)
        except (ValueError, RecursionError, TypeError, AttributeError, re.error) as exc:
            return ["gate.schema.json: the packaged schema cannot be used (" + type(exc).__name__ + ")"]
        faults.extend(name + ": " + m for m in source_faults(gate))
        if isinstance(gate_id, str):
            seen.add(gate_id)
            if gate_id not in checks.CHECKS:
                faults.append(name + ": there is no check for " + gate_id + " in CHECKS")
    for gate_id in sorted(set(checks.CHECKS) - seen):
        faults.append("CHECKS has " + gate_id + " but there is no gate in the packaged gates.json")
    return faults


def gate_titles(root=None):
    """Map of gate id to title, from the checkout when run inside it and from the package otherwise."""
    titles = {}
    if in_repo(root):
        for _, data, error in load_gate_files(ROOT if root is None else root):
            if error is None and isinstance(data, dict):
                titles[data.get("id")] = data.get("title", "")
        return titles
    try:
        with open(DATA_DIR / "gates.json", "r", encoding="utf-8") as handle:
            for data in json.load(handle)["gates"]:
                titles[data.get("id")] = data.get("title", "")
    except (OSError, ValueError, RecursionError, KeyError, TypeError, AttributeError):
        pass
    return titles


PAGES_URL = "https://homayoun-safarpour.github.io/agent-assurance-gates/"


def build_outputs(root=ROOT):
    """Return (gates.json text, llms.txt text) built from the gate files."""
    gates = []
    for _, data, error in load_gate_files(root):
        if error is None:
            gates.append(data)
    gates.sort(key=lambda g: g["id"])
    bundle = json.dumps({"version": 1, "gates": gates}, indent=2, ensure_ascii=False) + "\n"
    lines = [
        "# Agent assurance gates",
        "",
        "A vendor-neutral set of checks that a team shipping a tool-using AI agent can run",
        "against a record of one agent run. Each gate has a plain question, a machine-run",
        "check and a planted bad example. Status: draft. This is guidance, not legal advice.",
        "",
        "All gates in one file: " + PAGES_URL + "gates.json",
        "Evidence format: " + PAGES_URL + "evidence.html",
        "Law dates: " + PAGES_URL + "law.html",
        "",
        "Gates:",
    ]
    for gate in gates:
        lines.append("- " + gate["id"] + ": " + gate["question"] + " " + PAGES_URL + "gates/" + gate["id"] + ".html")
    return bundle, "\n".join(lines) + "\n"


def _write_text(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)


def cmd_validate(args):
    faults = validate_repo(ROOT)
    if faults:
        for fault in faults:
            print("FAULT  " + fault)
        print(str(len(faults)) + " fault(s).")
        return 1
    print("OK: every gate file is valid and has a check and examples.")
    return 0


def _report_faults(faults, what):
    print("The gate set is broken, so " + what + " did not run:", file=sys.stderr)
    for fault in faults:
        print("FAULT  " + fault, file=sys.stderr)


def parse_only(text, known):
    """Return the list of gate ids in a comma-separated text, or raise ValueError naming the unknown ones."""
    ids = [part.strip() for part in (text or "").split(",") if part.strip()]
    unknown = [gate_id for gate_id in ids if gate_id not in known]
    if unknown:
        raise ValueError("unknown gate id: " + ", ".join(clean(u) for u in unknown))
    return ids


def cmd_check(args):
    if in_repo():
        faults = validate_repo(ROOT)
    else:
        faults = validate_bundle(DATA_DIR)
    if faults:
        _report_faults(faults, "check")
        return 2
    try:
        only = parse_only(getattr(args, "only", None), set(checks.CHECKS))
    except ValueError as exc:
        print("error: " + str(exc), file=sys.stderr)
        return 2
    for flag, path in (("--trace", args.trace), ("--manifest", args.manifest)):
        if not isinstance(path, str) or not os.path.isfile(path):
            print("error: " + flag + " must be the path of a regular file that exists: " + clean(path),
                  file=sys.stderr)
            return 2
    evidence = checks.read_evidence(args.trace, args.manifest)
    results = checks.run_all(evidence)
    titles = gate_titles()
    if args.json:
        for item in results:
            item["title"] = titles.get(item["gate"], "")
        payload = {"results": results}
        if only:
            payload["enforced"] = only
        print(json.dumps(payload, indent=2))
    else:
        for text in format_results(results, titles):
            print(text)
        if only:
            print("Exit code decided by: " + ", ".join(only))
    decisive = [item for item in results if not only or item["gate"] in only]
    return 1 if any(item["result"] == "fail" for item in decisive) else 0


def format_results(results, titles):
    """The lines that `check` prints, one string per line."""
    out = []
    for item in results:
        out.append(LABELS[item["result"]] + "  " + item["gate"] + "  " + titles.get(item["gate"], ""))
        for f in item["findings"]:
            where = "line " + str(f["line"]) + ": " if f["line"] is not None else ""
            out.append("    " + where + f["message"])
    return out


def cmd_site(args):
    faults = validate_repo(ROOT)
    if faults:
        _report_faults(faults, "site build")
        return 1
    import importlib.util
    # The folder is called site, so it is loaded by path (a package called site would clash with the standard one).
    spec = importlib.util.spec_from_file_location("agentgates_site_build", ROOT / "site" / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    count = module.build_site(ROOT, ROOT / "site" / "out")
    print("Wrote " + str(count) + " files to site/out.")
    return 0


def cmd_build(args):
    faults = validate_repo(ROOT)
    if faults:
        _report_faults(faults, "build")
        return 1
    bundle, index = build_outputs(ROOT)
    _write_text(ROOT / "gates.json", bundle)
    _write_text(ROOT / "llms.txt", index)
    data_dir = ROOT / "agentgates" / "data"
    data_dir.mkdir(parents=True, exist_ok=True)
    _write_text(data_dir / "gates.json", bundle)
    (data_dir / "gate.schema.json").write_bytes((ROOT / "schema" / "gate.schema.json").read_bytes())
    print("Wrote gates.json, llms.txt and the package data.")
    return 0


def cmd_hash(args):
    """Print the args_sha256 of a JSON object, computed exactly as the gates compute it."""
    text = sys.stdin.read() if args.json_text == "-" else args.json_text
    try:
        # The same reading as the trace: exact numbers, no NaN or Infinity, no repeated key.
        value = json.loads(text, parse_float=Decimal, parse_constant=checks._reject_constant,
                           object_pairs_hook=checks._no_duplicates)
    except (ValueError, RecursionError, ArithmeticError):
        print("error: the input is not valid JSON (a repeated key, NaN and Infinity are not accepted)", file=sys.stderr)
        return 2
    if not isinstance(value, dict) or checks._too_deep(value):
        print("error: the input must be one JSON object, nested at most " + str(checks.MAX_DEPTH) + " levels",
              file=sys.stderr)
        return 2
    digest = checks.args_sha256(value)
    if digest is None:
        print("error: the arguments cannot be put in canonical form", file=sys.stderr)
        return 2
    print(digest)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="agentgates", description="Assurance gates for tool-using AI agents.")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("validate", help="check the gate files").set_defaults(func=cmd_validate)
    check = sub.add_parser("check", help="run all gates on one run record")
    check.add_argument("--trace", required=True, help="path to trace.jsonl")
    check.add_argument("--manifest", required=True, help="path to manifest.json")
    check.add_argument("--json", action="store_true", help="print the results as JSON")
    check.add_argument("--only", default="", metavar="ID,ID",
                       help="only these gates decide the exit code (comma-separated gate ids); empty means all")
    check.set_defaults(func=cmd_check)
    hash_parser = sub.add_parser("hash", help="print the args_sha256 of the arguments of a tool call")
    hash_parser.add_argument("json_text", metavar="JSON",
                             help="the arguments as one JSON object, or - to read it from standard input")
    hash_parser.set_defaults(func=cmd_hash)
    sub.add_parser("build", help="write gates.json and llms.txt").set_defaults(func=cmd_build)
    sub.add_parser("site", help="write the static site to site/out").set_defaults(func=cmd_site)
    args = parser.parse_args(argv)
    # A narrow console must not make the report fail: unprintable characters are escaped.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError, OSError):
            pass
    return args.func(args)
