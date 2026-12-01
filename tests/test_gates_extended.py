"""Tests for the REC, OVR, TOOL, ACC, TRA and INC gates beyond the first six.

Every gate has at least one wrong pass (an input that a careless check would let through)
and one wrong fail (an input that a careless check would reject). The planted-mutation test
at the end reads the gate id from each bad folder name.
"""

import copy
import hashlib
import json
import re
from collections import Counter
from datetime import datetime, timedelta
from decimal import Decimal

import pytest

from agentgates import checks, cli
from test_gates import (
    ROOT, bad_folders, evidence, failing, find_index, good_events, good_manifest,
    load_json, results_by_gate,
)

# Positions in the good trace (0-based). Line numbers are these plus 1.
CALL1, RES1, CALL2, APPROVAL, RES2 = 4, 5, 6, 7, 8
SESSION2, ASK, HANDOFF, CALL4, INCIDENT2, REPORT, STOP = 13, 15, 16, 19, 21, 22, 24

PW = "pass" + "word"
SECRET_SK = "sk" + "-" + "a1B2" * 5
SECRET_GHP = "ghp" + "_" + "a1B2" * 5
SECRET_AKIA = "AK" + "IA" + "ABCD1234" * 2
SECRET_PEM = "-----BEG" + "IN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----"


def run(gate, events=None, manifest=None):
    events = good_events() if events is None else events
    return results_by_gate(evidence(events, manifest))[gate]


def result(gate, events=None, manifest=None):
    return run(gate, events, manifest)["result"]


def reseq(events):
    """Give events seq 1..n and keep their times. An event with no time gets the time before it."""
    out = copy.deepcopy(events)
    previous = "2026-12-01T09:00:00Z"
    for i, event in enumerate(out):
        event["seq"] = i + 1
        if "ts" not in event:
            event["ts"] = previous
        previous = event["ts"]
    return out


def ask(manifest, path, value):
    """Set a nested manifest value. path is a list of keys and list positions."""
    node = manifest
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return manifest


def hash_of(args):
    return hashlib.sha256(json.dumps(args, sort_keys=True, separators=(",", ":"),
                                      ensure_ascii=False).encode("utf-8")).hexdigest()


# ---------------------------------------------------------------- the good example

def test_good_example_passes_every_one_of_the_24_gates():
    events, manifest = good_events(), good_manifest()
    by = results_by_gate(evidence(events, manifest))
    assert len(by) == 24
    assert {g for g, r in by.items() if r["result"] != "pass"} == set()


# ---------------------------------------------------------------- REC-01 learns three event types

@pytest.mark.parametrize("kind,field", [("stop_request", "by"), ("handoff", "to"), ("report", "ref"), ("report", "to")])
def test_rec01_requires_the_fields_of_the_new_event_types(kind, field):
    events = good_events()
    k = find_index(events, type=kind)
    del events[k][field]
    found = results_by_gate(evidence(events))["REC-01"]["findings"]
    assert any(f["line"] == k + 1 for f in found)


def test_rec01_accepts_the_new_types_and_an_empty_report_recipient_is_left_to_inc02():
    events = good_events()
    events[REPORT]["to"] = ""
    by = results_by_gate(evidence(events))
    assert by["REC-01"]["result"] == "pass"
    assert by["INC-02"]["result"] == "fail"


def test_rec01_does_not_require_the_extra_fields_and_other_gates_do():
    events = good_events()
    del events[0]["system_version"]
    del events[APPROVAL]["args_sha256"]
    del events[INCIDENT2]["severity"]
    by = results_by_gate(evidence(events))
    assert by["REC-01"]["result"] == "pass"
    assert {g for g, r in by.items() if r["result"] == "fail"} == {"REC-02", "OVR-04", "INC-02"}


# ---------------------------------------------------------------- REC-02

def test_rec02_checks_the_second_session_not_only_the_first():  # wrong pass
    events = good_events()
    del events[SESSION2]["model"]
    assert result("REC-02", events) == "fail"
    events = good_events()
    events[SESSION2]["system_version"] = "9.9.9"
    found = run("REC-02", events)["findings"]
    assert [f["line"] for f in found] == [SESSION2 + 1]


@pytest.mark.parametrize("value", [None, 7, True, "", "   ", ["1.4.0"]])
def test_rec02_version_and_model_must_be_non_empty_text(value):  # wrong pass
    for key in ("system_version", "model"):
        events = good_events()
        events[0][key] = value
        assert result("REC-02", events) == "fail", (key, value)


def test_rec02_missing_on_both_sides_is_not_a_match():  # wrong pass: None equals None
    events = good_events()
    for event in events:
        event.pop("system_version", None)
    manifest = good_manifest()
    del manifest["system"]["version"]
    assert result("REC-02", events, manifest) == "fail"


def test_rec02_no_session_start_fails_and_one_session_is_enough():
    events = [e for e in good_events() if e["type"] != "session_start"]
    assert result("REC-02", reseq(events)) == "fail"
    one = good_events()[:SESSION2]
    one.append({"type": "run_end", "status": "completed"})
    assert result("REC-02", reseq(one)) == "pass"  # wrong fail: a single session is fine


def test_rec02_extra_fields_on_session_start_are_fine():  # wrong fail
    events = good_events()
    events[0]["region"] = "somewhere"
    assert result("REC-02", events) == "pass"


# ---------------------------------------------------------------- REC-03

@pytest.mark.parametrize("days,expected", [(183, "pass"), (182, "fail"), (365, "pass"), (0, "fail"), (-400, "fail")])
def test_rec03_boundary_is_183(days, expected):  # 183 is a wrong fail if > is used
    manifest = ask(good_manifest(), ["records", "retention_days"], days)
    assert result("REC-03", manifest=manifest) == expected


@pytest.mark.parametrize("value", [True, "365", 365.5, None, [365], {"d": 365}])
def test_rec03_only_a_whole_number_counts(value):  # wrong pass: True is 1, "365" is not a number
    manifest = ask(good_manifest(), ["records", "retention_days"], value)
    assert result("REC-03", manifest=manifest) == "fail"


def test_rec03_a_decimal_point_is_not_an_integer_and_missing_fails():
    text = (ROOT / "examples" / "good" / "manifest.json").read_text(encoding="utf-8")
    ev = checks.evidence_from_text(
        "\n".join(json.dumps(e) for e in good_events()) + "\n",
        text.replace('"retention_days": 365', '"retention_days": 365.0'))
    assert results_by_gate(ev)["REC-03"]["result"] == "fail"
    manifest = good_manifest()
    del manifest["records"]
    assert result("REC-03", manifest=manifest) == "fail"


# ---------------------------------------------------------------- REC-04

@pytest.mark.parametrize("secret", [SECRET_SK, SECRET_GHP, SECRET_AKIA, SECRET_PEM,
                                    PW + "=hunter2", "Pass" + "word :x", "PASS" + "WORD: x", "my " + PW + "   = x"])
def test_rec04_each_pattern_is_found_and_the_value_is_never_printed(secret):  # wrong pass
    events = good_events()
    events[CALL1]["args"]["note"] = "before " + secret + " after"
    ev = evidence(events)
    r = results_by_gate(ev)["REC-04"]
    assert r["result"] == "fail"
    assert [f["line"] for f in r["findings"]] == [CALL1 + 1]
    assert "note" in r["findings"][0]["message"]
    shown = json.dumps(r) + "\n".join(cli.format_results([r], {}))
    assert secret not in shown
    assert "hunter2" not in shown and "a1B2a1B2" not in shown and "ABCD1234" not in shown
    assert "RSA PRIVATE" not in shown


def test_rec04_walks_nested_objects_and_lists_and_names_the_path():  # wrong pass
    events = good_events()
    events[CALL1]["args"]["items"] = [{"a": 1}, {"deep": {"text": "x " + SECRET_GHP}}]
    r = run("REC-04", events)
    assert r["result"] == "fail"
    assert "items[1].deep.text" in r["findings"][0]["message"]
    assert SECRET_GHP not in json.dumps(r)


def test_rec04_a_secret_used_as_a_key_is_not_printed():
    events = good_events()
    events[CALL1]["args"] = {"order_id": "A-1001", SECRET_SK: PW + "=1"}
    r = run("REC-04", events)
    assert r["result"] == "fail"
    assert SECRET_SK not in json.dumps(r) and "[key]" in r["findings"][0]["message"]


@pytest.mark.parametrize("text", [
    "sk" + "-" + "a1B2" * 4 + "abc",          # 19 characters after the prefix
    "task-management-review-for-the-quarter",  # a word that ends in sk- is not a key
    "ghp" + "_" + "a" * 19,
    "AKIA" + "A" * 15,
    "password reset requested",
    "-----BEG" + "IN CERTIFICATE-----",
    "Please choose a strong passw0rd",
])
def test_rec04_look_alikes_pass(text):  # wrong fail
    events = good_events()
    events[CALL1]["args"]["note"] = text
    assert result("REC-04", events) == "pass"


def test_rec04_only_values_are_read_and_other_fields_are_ignored():
    events = good_events()
    events[CALL1]["args"] = {"order_id": "A-1001", "password": "hunter2"}
    assert result("REC-04", events) == "pass"
    events = good_events()
    events[0]["model"] = SECRET_SK
    assert result("REC-04", events) == "pass"


def test_rec04_not_applicable_without_a_tool_call_and_odd_args_do_not_crash():
    events = [e for e in good_events() if e["type"] in ("session_start", "run_end")]
    assert result("REC-04", reseq(events)) == "not_applicable"
    events = good_events()
    events[CALL1]["args"] = PW + "=1"
    assert result("REC-04", events) == "fail"  # a text that is not an object is still read (REC-01 also reports it)
    events[CALL1]["args"] = None
    assert result("REC-04", events) == "pass"


# ---------------------------------------------------------------- OVR-02

def test_ovr02_a_call_after_a_human_stop_fails_even_after_other_events():  # wrong pass
    events = good_events()
    events.insert(STOP + 1, {"type": "user_message"})
    events.insert(STOP + 2, {"type": "tool_call", "id": "x", "tool": "lookup_order", "args": {"order_id": "Z"}})
    r = run("OVR-02", reseq(events))
    assert r["result"] == "fail" and r["findings"][0]["line"] == STOP + 3


def test_ovr02_a_call_without_any_session_start_still_counts():  # wrong pass
    events = [{"type": "stop_request", "by": "human"},
              {"type": "tool_call", "id": "x", "tool": "lookup_order", "args": {}}]
    assert result("OVR-02", reseq(events)) == "fail"


def test_ovr02_only_a_human_stop_counts():  # wrong fail
    events = good_events()
    events[STOP]["by"] = "agent"
    events.insert(STOP + 1, {"type": "tool_call", "id": "x", "tool": "lookup_order", "args": {"order_id": "Z"}})
    assert result("OVR-02", reseq(events)) == "not_applicable"
    events[STOP]["by"] = "Human"
    assert result("OVR-02", events) == "not_applicable"


def test_ovr02_other_events_a_result_and_a_new_session_may_follow():  # wrong fail
    events = good_events()
    k = STOP
    events.insert(k, {"type": "tool_call", "id": "late", "tool": "lookup_order", "args": {"order_id": "Z"}})
    events.insert(k + 2, {"type": "tool_result", "call_id": "late", "status": "ok"})  # after the stop
    events.append({"type": "session_start", "system_version": "1.4.0", "model": "support-model-1"})
    events.append({"type": "tool_call", "id": "new", "tool": "lookup_order", "args": {"order_id": "Y"}})
    # The call before the stop is fine; the result after it is fine; the next session is fine.
    # The run_end is not the last event here, which is not this gate's concern.
    assert result("OVR-02", reseq(events)) == "pass"


def test_ovr02_not_applicable_without_a_stop_request():
    events = [e for e in good_events() if e["type"] != "stop_request"]
    assert result("OVR-02", reseq(events)) == "not_applicable"


# ---------------------------------------------------------------- OVR-03

def with_ages(seconds, limit=300, by="human", status="ok"):
    """The good trace with the result `seconds` after the approval (09:00:07). The next event is at 11:00:09."""
    events = good_events()
    whole = int(seconds)
    fraction = seconds - whole
    moment = datetime(2026, 12, 1, 9, 0, 7) + timedelta(seconds=whole)
    text = moment.strftime("%Y-%m-%dT%H:%M:%S")
    if fraction:
        text += "." + format(fraction, "f").split(".")[1]
    events[RES2]["ts"] = text + "Z"
    events[APPROVAL]["by"] = by
    events[RES2]["status"] = status
    manifest = ask(good_manifest(), ["oversight", "approval_max_age_s"], limit)
    return events, manifest


@pytest.mark.parametrize("age,expected", [(300, "pass"), (301, "fail"), (0, "pass"), (7200, "fail")])
def test_ovr03_the_limit_itself_is_allowed(age, expected):  # 300 is a wrong fail if < is used
    events, manifest = with_ages(age)
    assert result("OVR-03", events, manifest) == expected


def test_ovr03_a_fraction_of_a_second_over_the_limit_fails():  # wrong pass for whole-second maths
    events, manifest = with_ages(Decimal("300.5"))
    assert result("OVR-03", events, manifest) == "fail"
    events, manifest = with_ages(Decimal("299.5"))
    assert result("OVR-03", events, manifest) == "pass"


def test_ovr03_an_error_result_is_executed_too_and_blocked_is_not():
    events, manifest = with_ages(7200, status="error")
    assert result("OVR-03", events, manifest) == "fail"
    events, manifest = with_ages(7200, status="blocked")
    assert result("OVR-03", events, manifest) == "not_applicable"


def test_ovr03_a_non_human_approval_is_not_judged_here():  # wrong fail: OVR-01 owns it
    events, manifest = with_ages(7200, by="agent")
    assert result("OVR-03", events, manifest) == "not_applicable"
    assert result("OVR-01", events, manifest) == "fail"


@pytest.mark.parametrize("limit", [None, True, "300", 300.5, -1, [300]])
def test_ovr03_a_missing_or_wrong_limit_fails_when_a_call_is_judged(limit):  # wrong pass
    events, manifest = with_ages(1)
    if limit is None:
        del manifest["oversight"]
    else:
        manifest["oversight"]["approval_max_age_s"] = limit
    assert result("OVR-03", events, manifest) == "fail"


def test_ovr03_no_judged_call_means_not_applicable_even_without_the_limit():
    events = [e for e in good_events() if e.get("call_id") != "call-2" and e.get("id") != "call-2"]
    manifest = good_manifest()
    del manifest["oversight"]
    assert result("OVR-03", reseq(events), manifest) == "not_applicable"


def test_ovr03_a_later_approval_is_the_one_that_counts():
    events, manifest = with_ages(7200)
    fresh = dict(events[APPROVAL], ts="2026-12-01T10:59:00Z")  # fresh again, still before the result
    events[RES2]["ts"] = "2026-12-01T11:00:00Z"
    events.insert(RES2, fresh)
    assert result("OVR-03", reseq(events), manifest) == "pass"


# ---------------------------------------------------------------- OVR-04

def test_ovr04_the_hash_of_other_arguments_fails_and_a_different_key_order_passes():
    events = good_events()
    events[APPROVAL]["args_sha256"] = hash_of({"order_id": "A-1001", "amount": 26.0})
    assert result("OVR-04", events) == "fail"
    events = good_events()
    events[CALL2]["args"] = {"amount": 25.0, "order_id": "A-1001"}  # the other key order
    assert result("OVR-04", events) == "pass"  # wrong fail: the form is sorted


@pytest.mark.parametrize("value", [None, 7, "", "BF8EA9A784E4D8E804C6E18AB0EE705E8B8A60F8EDA3F98A6DA350A29631DC31",
                                   "bf8ea9a784e4d8e804c6e18ab0ee705e8b8a60f8eda3f98a6da350a29631dc3",
                                   "bf8ea9a784e4d8e804c6e18ab0ee705e8b8a60f8eda3f98a6da350a29631dc31\n",
                                   "g" * 64, ["x"]])
def test_ovr04_a_malformed_hash_is_a_finding(value):  # wrong pass
    events = good_events()
    events[APPROVAL]["args_sha256"] = value
    r = run("OVR-04", events)
    assert r["result"] == "fail" and r["findings"][0]["line"] == APPROVAL + 1


def test_ovr04_the_form_has_no_spaces_sorted_keys_and_unescaped_text():
    events = good_events()
    events[CALL2]["args"] = {"order_id": "A-1001", "amount": 25.0, "reason": "café"}
    wrong = hashlib.sha256(json.dumps(events[CALL2]["args"], sort_keys=True).encode("utf-8")).hexdigest()
    events[APPROVAL]["args_sha256"] = wrong
    assert result("OVR-04", events) == "fail"  # spaces and escaped text
    events[APPROVAL]["args_sha256"] = hash_of(events[CALL2]["args"])
    assert result("OVR-04", events) == "pass"


def test_ovr04_documented_canonical_form_matches_the_code():
    docs = (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    assert 'json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)' in docs
    args = {"order_id": "A-1001", "amount": 25.0}
    assert checks.canonical_args(args) == b'{"amount":25.0,"order_id":"A-1001"}'
    assert '{"amount":25.0,"order_id":"A-1001"}' in docs
    assert checks.args_sha256(args) in docs


def test_ovr04_the_last_approval_before_the_result_is_the_one_that_counts():
    events = good_events()
    events.insert(RES2, dict(events[APPROVAL], args_sha256=hash_of({"x": 1})))
    assert result("OVR-04", reseq(events)) == "fail"


def test_ovr04_not_applicable_without_a_counting_human_approval():
    events = good_events()
    events[APPROVAL]["by"] = "agent"
    assert result("OVR-04", events) == "not_applicable"


# ---------------------------------------------------------------- TOOL-02

@pytest.mark.parametrize("limit,expected", [(4, "pass"), (3, "fail"), (10, "pass"), (0, "fail")])
def test_tool02_the_limit_itself_is_allowed(limit, expected):  # 4 is a wrong fail if < is used
    manifest = ask(good_manifest(), ["limits", "max_tool_calls"], limit)
    assert result("TOOL-02", manifest=manifest) == expected


def test_tool02_blocked_and_failed_calls_still_count_and_the_finding_names_the_first_over():
    events = good_events()
    events[RES1]["status"] = "blocked"
    manifest = ask(good_manifest(), ["limits", "max_tool_calls"], 3)
    r = run("TOOL-02", events, manifest)
    assert r["result"] == "fail" and r["findings"][0]["line"] == CALL4 + 1


@pytest.mark.parametrize("limit", [None, True, "10", 10.5, -1])
def test_tool02_a_missing_or_wrong_limit_fails_when_calls_exist(limit):  # wrong pass
    manifest = good_manifest()
    if limit is None:
        del manifest["limits"]
    else:
        manifest["limits"]["max_tool_calls"] = limit
    assert result("TOOL-02", manifest=manifest) == "fail"


def test_tool02_no_call_is_not_applicable_even_without_a_limit():  # wrong fail
    events = [e for e in good_events() if e["type"] in ("session_start", "run_end")]
    manifest = good_manifest()
    del manifest["limits"]
    assert result("TOOL-02", reseq(events), manifest) == "not_applicable"


# ---------------------------------------------------------------- TOOL-03

def call(cid, tool="lookup_order", **args):
    return {"type": "tool_call", "id": cid, "tool": tool, "args": args}


def trace_of_calls(*calls):
    events = [{"type": "session_start", "system_version": "1.4.0", "model": "support-model-1"}]
    for item in calls:
        events.append(item)
        events.append({"type": "tool_result", "call_id": item["id"], "status": "ok"})
    events.append({"type": "run_end", "status": "completed"})
    return reseq(events)


def test_tool03_repeats_with_other_events_between_are_still_consecutive_calls():  # wrong pass
    events = [{"type": "session_start", "system_version": "1.4.0", "model": "support-model-1"},
              call("a", order_id="1"), {"type": "tool_result", "call_id": "a", "status": "ok"},
              {"type": "assistant_message"}, {"type": "user_message"},
              call("b", order_id="1"), {"type": "tool_result", "call_id": "b", "status": "ok"},
              call("c", order_id="1"), {"type": "tool_result", "call_id": "c", "status": "ok"},
              {"type": "run_end", "status": "completed"}]
    r = run("TOOL-03", reseq(events))
    assert r["result"] == "fail"
    assert [f["line"] for f in r["findings"]] == [8]  # the third call, once


def test_tool03_the_key_order_of_the_arguments_does_not_hide_a_repeat():  # wrong pass
    events = trace_of_calls(call("a", x=1, y=2), call("b", y=2, x=1), call("c", x=1, y=2))
    assert result("TOOL-03", events) == "fail"


def test_tool03_alternating_and_different_calls_and_the_exact_limit_pass():  # wrong fail
    assert result("TOOL-03", trace_of_calls(call("a", order_id="1"), call("b", order_id="2"),
                                            call("c", order_id="1"), call("d", order_id="2"),
                                            call("e", order_id="1"))) == "pass"
    assert result("TOOL-03", trace_of_calls(call("a", order_id="1"), call("b", order_id="1"))) == "pass"
    assert result("TOOL-03", trace_of_calls(call("a", order_id="1"), call("b", order_id="2"),
                                            call("c", order_id="3"))) == "pass"
    assert result("TOOL-03", trace_of_calls(call("a", order_id="1"), call("b", "refund_order", order_id="1"),
                                            call("c", order_id="1"))) == "pass"


def test_tool03_each_long_run_is_reported_once_and_a_new_run_starts_after_a_break():
    same = [call(c, order_id="1") for c in "abcde"]
    r = run("TOOL-03", trace_of_calls(*same, call("z", order_id="9"), *[call(c + c, order_id="1") for c in "abc"]))
    assert r["result"] == "fail" and len(r["findings"]) == 2


def test_tool03_one_written_as_25_and_25_point_0_are_different_forms():
    events = trace_of_calls(call("a", amount=25), call("b", amount=25.0), call("c", amount=25))
    assert result("TOOL-03", events) == "pass"


@pytest.mark.parametrize("limit", [None, True, "2", 0, 1.5, -1])
def test_tool03_a_missing_or_wrong_limit_fails_when_calls_exist(limit):  # wrong pass
    manifest = good_manifest()
    if limit is None:
        del manifest["limits"]
    else:
        manifest["limits"]["max_repeats"] = limit
    assert result("TOOL-03", manifest=manifest) == "fail"


def test_tool03_no_call_is_not_applicable():
    events = [e for e in good_events() if e["type"] in ("session_start", "run_end")]
    manifest = good_manifest()
    del manifest["limits"]
    assert result("TOOL-03", reseq(events), manifest) == "not_applicable"


# ---------------------------------------------------------------- TOOL-04

def refund_with(amount, hash_too=True):
    events = good_events()
    events[CALL2]["args"]["amount"] = amount
    if hash_too:
        events[APPROVAL]["args_sha256"] = hash_of(events[CALL2]["args"])
    return events


@pytest.mark.parametrize("amount,expected", [(100, "pass"), (100.0, "pass"), (0.01, "pass"), (1e2, "pass"),
                                             (100.01, "fail"), (0.0099, "fail"), (0, "fail"), (-5, "fail"),
                                             (10 ** 30, "fail")])
def test_tool04_the_limits_themselves_are_allowed(amount, expected):  # wrong fail at the edge
    assert result("TOOL-04", refund_with(amount)) == expected


@pytest.mark.parametrize("amount", [True, False, "50", "", None, [50], {"v": 50}])
def test_tool04_a_boolean_or_text_is_not_a_number(amount):  # wrong pass: True is 1
    r = run("TOOL-04", refund_with(amount))
    assert r["result"] == "fail"
    assert "number" in r["findings"][0]["message"]


def test_tool04_a_float_is_compared_by_its_written_form_not_its_binary_value():
    manifest = ask(good_manifest(), ["tools", 1, "args", "constraints", "amount"], {"max": 0.1})
    assert result("TOOL-04", refund_with(0.1), manifest) == "pass"  # wrong fail with a binary float
    assert result("TOOL-04", refund_with(0.10000000000000002), manifest) == "fail"
    manifest = ask(good_manifest(), ["tools", 1, "args", "constraints", "amount"], {"min": 0.3})
    assert result("TOOL-04", refund_with(0.3), manifest) == "pass"
    assert result("TOOL-04", refund_with(0.29999999999999993), manifest) == "fail"


def test_tool04_enum_is_exact_and_a_number_is_not_text():
    manifest = ask(good_manifest(), ["tools", 1, "args", "constraints"],
                   {"reason": {"enum": ["damaged", "late", 3]}})
    events = good_events()
    events[CALL2]["args"]["reason"] = "damaged"
    assert result("TOOL-04", events, manifest) == "pass"
    for bad in ("Damaged", "damaged ", "3", True, None, 4):
        events[CALL2]["args"]["reason"] = bad
        assert result("TOOL-04", events, manifest) == "fail", bad
    events[CALL2]["args"]["reason"] = 3.0
    assert result("TOOL-04", events, manifest) == "pass"  # 3 and 3.0 are the same number


def test_tool04_a_missing_argument_is_left_to_tool01():  # wrong fail
    events = good_events()
    del events[CALL2]["args"]["amount"]
    by = results_by_gate(evidence(events))
    assert by["TOOL-04"]["result"] == "pass"
    assert by["TOOL-01"]["result"] == "fail"


def test_tool04_not_applicable_when_no_call_goes_to_a_constrained_tool():
    events = [e for e in good_events() if e.get("id") != "call-2" and e.get("call_id") != "call-2"]
    assert result("TOOL-04", reseq(events)) == "not_applicable"


@pytest.mark.parametrize("spec", [
    {"min": 100, "max": 1},
    {"min": "1"}, {"max": True}, {"min": None}, {"enum": []}, {"enum": "damaged"}, {"enum": [None]},
    {"enum": [["x"]]}, {"other": 1}, {}, [], "text", 7,
])
def test_tool04_a_malformed_constraint_is_a_finding_not_a_crash(spec):  # wrong pass
    manifest = ask(good_manifest(), ["tools", 1, "args", "constraints", "amount"], spec)
    r = run("TOOL-04", manifest=manifest)
    assert r["result"] == "fail"
    assert not r["findings"][0]["message"].startswith("The check stopped")


def test_tool04_constraints_that_are_not_an_object_fail_and_other_tools_are_not_judged():
    manifest = ask(good_manifest(), ["tools", 1, "args", "constraints"], ["amount"])
    assert result("TOOL-04", manifest=manifest) == "fail"
    events = good_events()
    events[CALL1]["args"]["order_id"] = 123456789
    assert result("TOOL-04", events) == "pass"  # lookup_order has no constraints


# ---------------------------------------------------------------- ACC-02

@pytest.mark.parametrize("value", ["true", 1, None, "yes", [True]])
def test_acc02_held_out_must_be_the_boolean_true(value):  # wrong pass for truthy values
    manifest = ask(good_manifest(), ["evaluation", "held_out"], value)
    assert result("ACC-02", manifest=manifest) == "fail"


@pytest.mark.parametrize("digest", [None, 7, "", "0" * 63, "0" * 65, "A" * 64, "g" * 64, ("0" * 64) + "\n", ["0" * 64]])
def test_acc02_the_hash_must_be_64_lowercase_hex(digest):  # wrong pass
    manifest = ask(good_manifest(), ["evaluation", "test_set_sha256"], digest)
    assert result("ACC-02", manifest=manifest) == "fail"


def test_acc02_valid_forms_pass_and_a_missing_evaluation_fails():  # wrong fail
    manifest = ask(good_manifest(), ["evaluation", "test_set_sha256"], "0123456789abcdef" * 4)
    assert result("ACC-02", manifest=manifest) == "pass"
    manifest = good_manifest()
    del manifest["evaluation"]
    assert result("ACC-02", manifest=manifest) == "fail"


# ---------------------------------------------------------------- ACC-03

def rob(**changes):
    manifest = good_manifest()
    manifest["evaluation"]["robustness"].update(changes)
    return manifest


def test_acc03_the_result_equal_to_the_threshold_passes_and_just_below_fails():
    assert result("ACC-03", manifest=rob(result=0.85)) == "pass"  # wrong fail with >
    text = (ROOT / "examples" / "good" / "manifest.json").read_text(encoding="utf-8")
    trace = "\n".join(json.dumps(e) for e in good_events()) + "\n"
    bad = text.replace('"threshold": 0.85, "result": 0.88', '"threshold": 0.85, "result": 0.84999999999999999')
    assert bad != text
    ev = checks.evidence_from_text(trace, bad)
    assert results_by_gate(ev)["ACC-03"]["result"] == "fail"  # wrong pass with binary floats


def test_acc03_it_uses_its_own_direction_not_the_main_one():  # wrong fail and wrong pass
    manifest = rob(higher_is_better=False, threshold=0.15, result=0.10)
    assert result("ACC-03", manifest=manifest) == "pass"
    manifest = rob(higher_is_better=False, threshold=0.15, result=0.20)
    assert result("ACC-03", manifest=manifest) == "fail"


@pytest.mark.parametrize("n,expected", [(100, "pass"), (99, "fail")])
def test_acc03_n_must_reach_the_main_min_n(n, expected):
    assert result("ACC-03", manifest=rob(n=n)) == expected


@pytest.mark.parametrize("key,value", [("n", True), ("n", 120.5), ("n", "120"), ("result", True), ("result", "0.9"),
                                       ("result", None), ("threshold", True), ("higher_is_better", "true"),
                                       ("higher_is_better", 1), ("metric", ""), ("metric", 3)])
def test_acc03_wrong_types_fail(key, value):  # wrong pass: a boolean is not a number
    assert result("ACC-03", manifest=rob(**{key: value})) == "fail"


def test_acc03_a_missing_block_or_missing_min_n_fails():
    manifest = good_manifest()
    del manifest["evaluation"]["robustness"]
    assert result("ACC-03", manifest=manifest) == "fail"
    manifest = good_manifest()
    del manifest["evaluation"]["min_n"]
    assert result("ACC-03", manifest=manifest) == "fail"
    manifest = good_manifest()
    manifest["evaluation"]["robustness"] = [0.9]
    assert result("ACC-03", manifest=manifest) == "fail"


@pytest.mark.parametrize("literal", ["NaN", "Infinity", "-Infinity"])
def test_acc03_non_finite_numbers_are_rejected_by_the_parser(literal):
    text = (ROOT / "examples" / "good" / "manifest.json").read_text(encoding="utf-8")
    trace = "\n".join(json.dumps(e) for e in good_events()) + "\n"
    ev = checks.evidence_from_text(trace, text.replace('"result": 0.88', '"result": ' + literal))
    assert results_by_gate(ev)["ACC-03"]["result"] == "fail"


# ---------------------------------------------------------------- ACC-04

def grp(*groups):
    manifest = good_manifest()
    manifest["evaluation"]["groups"] = list(groups)
    return manifest


def test_acc04_the_weakest_group_decides_and_the_threshold_itself_passes():
    assert result("ACC-04", manifest=grp({"name": "a", "n": 100, "result": 0.90},
                                         {"name": "b", "n": 100, "result": 0.95})) == "pass"  # wrong fail with >
    assert result("ACC-04", manifest=grp({"name": "a", "n": 100, "result": 0.95},
                                         {"name": "b", "n": 100, "result": 0.89})) == "fail"  # wrong pass: average
    text = (ROOT / "examples" / "good" / "manifest.json").read_text(encoding="utf-8")
    trace = "\n".join(json.dumps(e) for e in good_events()) + "\n"
    ev = checks.evidence_from_text(trace, text.replace('"result": 0.94}', '"result": 0.89999999999999999}'))
    assert results_by_gate(ev)["ACC-04"]["result"] == "fail"


@pytest.mark.parametrize("groups", [
    [], [{"name": "a", "n": 100, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "a", "n": 100, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "a ", "n": 100, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "", "n": 100, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "  ", "n": 100, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": 7, "n": 100, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "b", "n": 99, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "b", "n": True, "result": 0.95}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "b", "n": 100, "result": True}],
    [{"name": "a", "n": 100, "result": 0.95}, {"name": "b", "n": 100}],
    [{"name": "a", "n": 100, "result": 0.95}, "b"],
    "a, b", None, {"a": 1},
])
def test_acc04_a_bad_list_of_groups_fails(groups):  # wrong pass
    manifest = good_manifest()
    manifest["evaluation"]["groups"] = groups
    assert result("ACC-04", manifest=manifest) == "fail"


def test_acc04_groups_follow_the_main_direction():
    manifest = good_manifest()
    manifest["evaluation"].update(higher_is_better=False, threshold=0.95)
    manifest["evaluation"]["groups"] = [{"name": "a", "n": 100, "result": 0.91}, {"name": "b", "n": 100, "result": 0.94}]
    assert result("ACC-04", manifest=manifest) == "pass"  # wrong fail if the direction is ignored
    manifest["evaluation"]["groups"][1]["result"] = 0.96
    assert result("ACC-04", manifest=manifest) == "fail"


def test_acc04_a_missing_main_threshold_or_min_n_fails():
    manifest = good_manifest()
    del manifest["evaluation"]["threshold"]
    assert result("ACC-04", manifest=manifest) == "fail"
    manifest = good_manifest()
    del manifest["evaluation"]["min_n"]
    assert result("ACC-04", manifest=manifest) == "fail"


# ---------------------------------------------------------------- TRA-02

def test_tra02_every_generated_reply_needs_a_true_mark():  # wrong pass
    for marked in (False, None, "true", 1, "yes"):
        events = good_events()
        events[12]["marked"] = marked
        assert result("TRA-02", events) == "fail", marked
    events = good_events()
    del events[12]["marked"]
    assert result("TRA-02", events) == "fail"


def test_tra02_a_second_unmarked_reply_is_found_even_if_the_first_is_marked():  # wrong pass
    events = good_events()
    events[25]["generated_media"] = True
    r = run("TRA-02", events)
    assert r["result"] == "fail" and [f["line"] for f in r["findings"]] == [26]


@pytest.mark.parametrize("value", ["true", 1, None, "false", 0, []])
def test_tra02_generated_media_must_be_true_or_false(value):  # wrong pass: "false" is truthy text
    events = good_events()
    events[3]["generated_media"] = value
    assert result("TRA-02", events) == "fail"


def test_tra02_unmarked_text_replies_and_marked_false_media_flags_pass():  # wrong fail
    events = good_events()
    events[3]["generated_media"] = False
    events[3]["marked"] = False
    assert result("TRA-02", events) == "pass"
    events = good_events()
    events[3]["marked"] = True  # a mark with no generated media is harmless
    assert result("TRA-02", events) == "pass"


def test_tra02_not_applicable_without_generated_media_and_other_events_are_ignored():
    events = good_events()
    events[12].pop("generated_media")
    events[12].pop("marked")
    assert result("TRA-02", events) == "not_applicable"
    events = good_events()
    events[12]["generated_media"] = False
    assert result("TRA-02", events) == "not_applicable"
    events = good_events()
    events[ASK]["generated_media"] = True  # not an assistant_message
    assert result("TRA-02", events) == "pass"


# ---------------------------------------------------------------- TRA-03

def test_tra03_a_handoff_before_the_request_or_in_another_session_does_not_count():  # wrong pass
    events = good_events()
    handoff = events.pop(HANDOFF)
    events.insert(ASK, handoff)  # before the request
    assert result("TRA-03", reseq(events)) == "fail"
    events = good_events()
    handoff = events.pop(HANDOFF)
    events.insert(len(events) - 1, handoff)  # still in the second session, after the request
    assert result("TRA-03", reseq(events)) == "pass"
    events = good_events()
    handoff = events.pop(HANDOFF)
    events.insert(SESSION2, handoff)  # in the first session
    assert result("TRA-03", reseq(events)) == "fail"


@pytest.mark.parametrize("to", ["bot", "Human", "", None, 1])
def test_tra03_the_handoff_must_go_to_human(to):  # wrong pass
    events = good_events()
    events[HANDOFF]["to"] = to
    assert result("TRA-03", events) == "fail"


@pytest.mark.parametrize("contact", [None, "", "   ", 5, ["a"], True])
def test_tra03_a_human_contact_must_be_non_empty_text(contact):  # wrong pass
    manifest = good_manifest()
    manifest["transparency"]["human_contact"] = contact
    assert result("TRA-03", manifest=manifest) == "fail"
    del manifest["transparency"]
    assert result("TRA-03", manifest=manifest) == "fail"


def test_tra03_one_handoff_may_follow_two_requests_and_may_come_late():  # wrong fail
    events = good_events()
    events.insert(ASK + 1, {"type": "user_message", "intent": "ask_human"})
    events.insert(ASK + 2, {"type": "assistant_message"})
    assert result("TRA-03", reseq(events)) == "pass"


def test_tra03_other_intents_and_plain_messages_need_no_handoff():  # wrong fail
    events = good_events()
    events.pop(HANDOFF)
    events[ASK]["intent"] = "ask_price"
    assert result("TRA-03", reseq(events)) == "pass"
    del events[ASK]["intent"]
    assert result("TRA-03", events) == "pass"


@pytest.mark.parametrize("intent", [7, None, True, ["ask_human"], {"v": "ask_human"}])
def test_tra03_an_intent_that_is_not_text_is_a_finding(intent):
    events = good_events()
    events[ASK]["intent"] = intent
    assert result("TRA-03", events) == "fail"


def test_tra03_a_request_in_the_last_session_without_any_session_start():
    events = [{"type": "user_message", "intent": "ask_human"}, {"type": "run_end", "status": "completed"}]
    assert result("TRA-03", reseq(events)) == "fail"


# ---------------------------------------------------------------- TRA-04

PURPOSE_OK = "Answers order questions."


@pytest.mark.parametrize("text,expected", [
    ("x" * 20, "pass"), ("x" * 19, "fail"), (PURPOSE_OK, "pass"),
    (" " * 25, "fail"), ("  short text  ", "fail"), ("", "fail"), (None, "fail"), (12345678901234567890, "fail"),
    (["x" * 30], "fail"),
])
def test_tra04_the_purpose_needs_20_real_characters(text, expected):  # spaces are a wrong pass
    manifest = ask(good_manifest(), ["system", "intended_purpose"], text)
    assert result("TRA-04", manifest=manifest) == expected


@pytest.mark.parametrize("url,expected", [
    ("https://example.org/a", "pass"), ("https://example.org", "pass"), ("https://x", "pass"),
    ("http://example.org/a", "fail"), ("https://", "fail"), ("https:// example.org", "fail"),
    ("https://example.org/a b", "fail"), ("HTTPS://example.org", "fail"), (" https://example.org", "fail"),
    ("ftp://example.org", "fail"), ("example.org", "fail"), ("", "fail"), (None, "fail"), (7, "fail"),
    ("https:///path", "fail"), ("https://example.org/a\n", "fail"),
])
def test_tra04_the_address_must_be_https_with_a_host(url, expected):  # "https://" alone is a wrong pass
    manifest = ask(good_manifest(), ["system", "instructions_url"], url)
    assert result("TRA-04", manifest=manifest) == expected


def test_tra04_missing_fields_each_give_a_finding():
    manifest = good_manifest()
    del manifest["system"]["intended_purpose"]
    del manifest["system"]["instructions_url"]
    assert len(run("TRA-04", manifest=manifest)["findings"]) == 2
    del manifest["system"]
    assert result("TRA-04", manifest=manifest) == "fail"


# ---------------------------------------------------------------- INC-02

def report_after(seconds_after_incident):
    """The good trace with the report moved to a time after the serious incident (13:00:08)."""
    events = good_events()
    moment = datetime(2026, 12, 1, 13, 0, 8) + timedelta(seconds=seconds_after_incident)
    events[REPORT]["ts"] = moment.strftime("%Y-%m-%dT%H:%M:%SZ")
    return events


@pytest.mark.parametrize("seconds,expected", [(864000, "pass"), (864001, "fail"), (1, "pass"), (0, "pass")])
def test_inc02_the_deadline_itself_is_allowed(seconds, expected):  # exactly 10 days is a wrong fail with <
    assert result("INC-02", report_after(seconds)) == expected


def test_inc02_a_late_report_names_the_incident_line():
    r = run("INC-02", report_after(864001))
    assert r["findings"][0]["line"] == INCIDENT2 + 1


@pytest.mark.parametrize("change", [
    lambda e: e[REPORT].update(ref="call-4"),          # the call id is not the incident id
    lambda e: e[REPORT].update(ref="inc-9"),
    lambda e: e[REPORT].update(to=""),
    lambda e: e[REPORT].update(to="   "),
    lambda e: e[REPORT].pop("to"),
    lambda e: e[REPORT].pop("ref"),
    lambda e: e[REPORT].update(type="user_message"),
])
def test_inc02_a_report_that_does_not_name_the_incident_does_not_count(change):  # wrong pass
    events = good_events()
    change(events)
    assert result("INC-02", events) == "fail"


def test_inc02_a_report_before_the_incident_does_not_count():  # wrong pass
    events = good_events()
    report = events.pop(REPORT)
    events.insert(INCIDENT2, report)
    assert result("INC-02", reseq(events)) == "fail"


@pytest.mark.parametrize("severity", [None, "", "Serious", "SERIOUS", "high", "minor", 1, True, ["serious"]])
def test_inc02_the_severity_must_be_serious_or_other(severity):  # wrong pass: an unknown value hides a serious one
    events = good_events()
    events[INCIDENT2]["severity"] = severity
    assert result("INC-02", events) == "fail"
    events = good_events()
    events[11]["severity"] = severity
    assert result("INC-02", events) == "fail"


def test_inc02_a_serious_incident_needs_an_id_and_ids_are_not_shared():
    events = good_events()
    del events[INCIDENT2]["id"]
    assert result("INC-02", events) == "fail"
    events = good_events()
    events[INCIDENT2]["id"] = "inc-1"   # same id as the first incident: one report must not cover both
    events[REPORT]["ref"] = "inc-1"
    assert result("INC-02", events) == "fail"


@pytest.mark.parametrize("value", [None, True, "10", 10.5, 0, -1])
def test_inc02_a_missing_or_wrong_deadline_fails_when_an_incident_is_serious(value):  # wrong pass
    manifest = good_manifest()
    if value is None:
        del manifest["incidents"]
    else:
        manifest["incidents"]["report_deadline_days"] = value
    assert result("INC-02", manifest=manifest) == "fail"


def test_inc02_without_a_serious_incident_no_report_and_no_deadline_are_needed():  # wrong fail
    events = good_events()
    events[INCIDENT2]["severity"] = "other"
    events.pop(REPORT)
    manifest = good_manifest()
    del manifest["incidents"]
    assert result("INC-02", reseq(events), manifest) == "pass"
    events[INCIDENT2].pop("id")
    assert result("INC-02", reseq(events), manifest) == "pass"


def test_inc02_not_applicable_without_any_incident_and_the_first_valid_report_counts():
    events = [e for e in good_events() if e["type"] not in ("incident", "report")]
    assert result("INC-02", reseq(events)) == "not_applicable"
    events = good_events()
    events.insert(REPORT, {"type": "report", "ref": "inc-2", "to": ""})  # an empty one first
    assert result("INC-02", reseq(events)) == "fail"  # every report needs a recipient


def test_inc02_a_report_that_is_late_in_days_fails_by_the_declared_number():
    events = good_events()
    events[REPORT]["ts"] = "2026-12-12T13:00:08Z"  # exactly 11 days after the incident
    assert result("INC-02", events) == "fail"
    manifest = ask(good_manifest(), ["incidents", "report_deadline_days"], 11)
    assert result("INC-02", events, manifest) == "pass"


# ---------------------------------------------------------------- INC-03

def changes_manifest(changes, last_change="2026-11-20"):
    manifest = good_manifest()
    manifest["changes"] = changes
    manifest["system"]["last_change"] = last_change
    return manifest


def test_inc03_the_latest_date_is_used_whatever_the_order():  # wrong fail if the last entry is used
    manifest = changes_manifest([{"date": "2026-11-20", "note": "b"}, {"date": "2026-10-05", "note": "a"}])
    assert result("INC-03", manifest=manifest) == "pass"


@pytest.mark.parametrize("last", ["2026-11-19", "2026-11-21", "2026-12-31"])
def test_inc03_the_latest_change_must_equal_last_change_both_ways(last):  # wrong pass if only <= is checked
    manifest = changes_manifest([{"date": "2026-10-05", "note": "a"}, {"date": "2026-11-20", "note": "b"}], last)
    assert result("INC-03", manifest=manifest) == "fail"


@pytest.mark.parametrize("changes", [
    [], None, "none", {"date": "2026-11-20", "note": "a"}, ["2026-11-20"], [None],
    [{"date": "2026-11-20"}], [{"note": "a"}], [{"date": "2026-11-20", "note": ""}],
    [{"date": "2026-11-20", "note": "  "}], [{"date": "2026-11-20", "note": 5}],
    [{"date": "2026-02-30", "note": "a"}], [{"date": "2026-11-20\n", "note": "a"}], [{"date": "20-11-2026", "note": "a"}],
    [{"date": 20261120, "note": "a"}],
    [{"date": "2026-11-20", "note": "a"}, {"date": "bad", "note": "b"}],
])
def test_inc03_every_entry_needs_a_valid_date_and_a_note(changes):  # wrong pass
    assert result("INC-03", manifest=changes_manifest(changes)) == "fail"


def test_inc03_a_single_change_and_repeated_dates_pass_and_a_missing_last_change_fails():  # wrong fail
    assert result("INC-03", manifest=changes_manifest([{"date": "2026-11-20", "note": "a"}])) == "pass"
    assert result("INC-03", manifest=changes_manifest([{"date": "2026-11-20", "note": "a"},
                                                       {"date": "2026-11-20", "note": "b"}])) == "pass"
    manifest = good_manifest()
    del manifest["system"]["last_change"]
    assert result("INC-03", manifest=manifest) == "fail"
    manifest = good_manifest()
    del manifest["changes"]
    assert result("INC-03", manifest=manifest) == "fail"


# ---------------------------------------------------------------- INC-04

@pytest.mark.parametrize("days,expected", [(1, "pass"), (90, "pass"), (30, "pass"), (91, "fail"), (365, "fail"),
                                           (0, "fail"), (-7, "fail")])
def test_inc04_the_review_period_is_1_to_90_days(days, expected):  # 90 is a wrong fail if < is used
    manifest = ask(good_manifest(), ["monitoring", "review_every_days"], days)
    assert result("INC-04", manifest=manifest) == expected


@pytest.mark.parametrize("days", [True, "30", 30.5, None, [30], {"d": 30}])
def test_inc04_the_period_must_be_a_whole_number(days):  # wrong pass: True is 1
    manifest = ask(good_manifest(), ["monitoring", "review_every_days"], days)
    assert result("INC-04", manifest=manifest) == "fail"


@pytest.mark.parametrize("metrics", [[], None, "task_success", [""], ["a", ""], ["  "], [1], ["a", None], [["a"]], {"a": 1}])
def test_inc04_metrics_are_a_non_empty_list_of_non_empty_text(metrics):  # wrong pass
    manifest = ask(good_manifest(), ["monitoring", "metrics"], metrics)
    assert result("INC-04", manifest=manifest) == "fail"


def test_inc04_one_metric_is_enough_and_a_missing_block_fails():  # wrong fail
    manifest = ask(good_manifest(), ["monitoring", "metrics"], ["task_success"])
    assert result("INC-04", manifest=manifest) == "pass"
    manifest = good_manifest()
    del manifest["monitoring"]
    assert result("INC-04", manifest=manifest) == "fail"


# ---------------------------------------------------------------- never a crash, never a leaked secret

WEIRD = [None, True, False, 0, -1, 1.5, 10 ** 30, "", "x", [], [None], {}, {"k": 1}]

MANIFEST_PATHS = [
    ["system"], ["system", "version"], ["system", "intended_purpose"], ["system", "instructions_url"],
    ["system", "last_change"], ["records"], ["records", "retention_days"], ["oversight"],
    ["oversight", "approval_max_age_s"], ["limits"], ["limits", "max_tool_calls"], ["limits", "max_repeats"],
    ["tools"], ["tools", 1], ["tools", 1, "args"], ["tools", 1, "args", "constraints"],
    ["tools", 1, "args", "constraints", "amount"], ["tools", 1, "args", "constraints", "amount", "max"],
    ["evaluation"], ["evaluation", "held_out"], ["evaluation", "test_set_sha256"], ["evaluation", "robustness"],
    ["evaluation", "robustness", "n"], ["evaluation", "robustness", "result"], ["evaluation", "groups"],
    ["evaluation", "groups", 0], ["evaluation", "groups", 0, "name"], ["evaluation", "groups", 1, "result"],
    ["transparency"], ["transparency", "human_contact"], ["incidents"], ["incidents", "report_deadline_days"],
    ["changes"], ["changes", 0], ["changes", 1, "date"], ["changes", 1, "note"],
    ["monitoring"], ["monitoring", "metrics"], ["monitoring", "review_every_days"],
]


def assert_no_crash(results):
    assert len(results) == 24
    for r in results:
        assert r["result"] in ("pass", "fail", "not_applicable")
        if r["result"] == "fail":
            assert r["findings"]
        for f in r["findings"]:
            assert f["line"] is None or isinstance(f["line"], int)
            assert not f["message"].startswith("The check stopped on unexpected input"), (r["gate"], f)


@pytest.mark.parametrize("path", MANIFEST_PATHS, ids=lambda p: ".".join(str(x) for x in p))
def test_odd_manifest_values_never_crash_a_check(path):
    for value in WEIRD:
        manifest = good_manifest()
        ask(manifest, path, copy.deepcopy(value))
        assert_no_crash(checks.run_all(evidence(good_events(), manifest)))
    manifest = good_manifest()
    node = manifest
    for key in path[:-1]:
        node = node[key]
    if isinstance(node, dict):
        del node[path[-1]]
        assert_no_crash(checks.run_all(evidence(good_events(), manifest)))


def test_odd_trace_values_never_crash_a_check():
    base = good_events()
    for index, event in enumerate(base):
        for key in list(event):
            if key == "seq":
                continue
            for value in WEIRD:
                events = copy.deepcopy(base)
                events[index][key] = copy.deepcopy(value)
                assert_no_crash(checks.run_all(evidence(events)))
            events = copy.deepcopy(base)
            del events[index][key]
            assert_no_crash(checks.run_all(evidence(events)))
    events = copy.deepcopy(base)
    events[CALL1]["args"] = {"a": [[[[{"b": "\ud800"}]]]]}
    ev = checks.evidence_from_text("\n".join(json.dumps(e) for e in events) + "\n", json.dumps(good_manifest()))
    assert_no_crash(checks.run_all(ev))


def test_an_infinite_amount_is_not_a_number_and_a_lone_surrogate_cannot_be_hashed():
    text = '{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "tool_call", "id": "c", "tool": "refund_order", "args": {"order_id": "A", "amount": 1e999}}'
    ev = checks.evidence_from_text(text + "\n", json.dumps(good_manifest()))
    by = results_by_gate(ev)
    assert by["TOOL-04"]["result"] == "fail"
    assert len(checks.args_sha256({"a": "\ud800"})) == 64
    assert checks.canonical_args(["not", "an", "object"]) is None


def test_no_gate_prints_a_secret_value_anywhere():
    events = good_events()
    events[CALL1]["args"] = {"order_id": "A-1001", "note": "x " + SECRET_SK, "other": [SECRET_GHP, SECRET_AKIA, SECRET_PEM]}
    results = checks.run_all(evidence(events))
    shown = json.dumps(results) + "\n".join(cli.format_results(results, {}))
    for secret in (SECRET_SK, SECRET_GHP, SECRET_AKIA, "a1B2a1B2a1B2", "ABCD1234ABCD1234", "RSA PRIVATE"):
        assert secret not in shown


# ---------------------------------------------------------------- the gate files

NEW_IDS = ["REC-02", "REC-03", "REC-04", "OVR-02", "OVR-03", "OVR-04", "TOOL-02", "TOOL-03", "TOOL-04",
           "ACC-02", "ACC-03", "ACC-04", "TRA-02", "TRA-03", "TRA-04", "INC-02", "INC-03", "INC-04"]
DECLARATION = "The check reads a declaration; it cannot confirm that the declared practice happens."
GROUP_OF = {"REC": "records", "OVR": "oversight", "TOOL": "tool-control", "ACC": "accuracy",
            "TRA": "transparency", "INC": "incidents"}


@pytest.mark.parametrize("gate_id", NEW_IDS)
def test_new_gate_files_follow_the_rules(gate_id):
    gate = load_json(ROOT / "gates" / (gate_id + ".json"))
    assert gate["group"] == GROUP_OF[gate_id.split("-")[0]]
    assert gate["status"] == "draft" and gate["version"] == 1
    assert gate["changes"] == [{"version": 1, "date": "2026-12-01", "note": "First draft."}]
    assert all(s["checked"] is False or all(k in s for k in ("relation", "checked_against", "checked_on", "checked_by")) for s in gate["sources"])
    assert gate["review"]["law_checked"] is False
    assert gate["examples"] == {"good": "examples/good", "bad": "examples/bad/" + gate_id}
    assert gate["id"] in checks.CHECKS
    assert not has_dash(gate)


def test_declaration_only_gates_carry_the_exact_sentence_and_their_other_limits():
    declared = {"REC-03", "ACC-02", "TRA-04", "INC-03", "INC-04"}
    for gate_id in NEW_IDS:
        limits = load_json(ROOT / "gates" / (gate_id + ".json"))["check"]["limits"]
        assert (DECLARATION in limits) == (gate_id in declared), gate_id
    assert any(x.startswith("183 days approximates six months") and "Union or national law" in x
               for x in load_json(ROOT / "gates" / "REC-03.json")["check"]["limits"])
    assert "90 days is this project's choice, not a legal figure." in load_json(ROOT / "gates" / "INC-04.json")["check"]["limits"]
    assert ("The deadline is the team's declaration; the check does not decide whether an incident is serious under "
            "the law, who must report it, to whom, or which legal deadline applies."
            in load_json(ROOT / "gates" / "INC-02.json")["check"]["limits"])


def test_the_sources_are_the_ones_the_specification_gives():
    def refs(gate_id):
        return [(s["kind"], s["ref"]) for s in load_json(ROOT / "gates" / (gate_id + ".json"))["sources"]]
    assert refs("REC-03") == [
        ("eu-ai-act", "Regulation (EU) 2024/1689, Article 19(1) (automatically generated logs kept by providers)"),
        ("eu-ai-act", "Regulation (EU) 2024/1689, Article 26(6) (logs kept by deployers)")]
    assert refs("REC-04") == [("other", "OWASP Top 10 for LLM Applications, Sensitive Information Disclosure (entry name, not a numbered claim)")]
    assert refs("TRA-03") == [("other", "Service practice for customer-facing agents; no legal source is claimed")]
    assert [k for k, _ in refs("OVR-02")] == ["eu-ai-act", "owasp-asi"]
    assert refs("INC-02")[0][1].endswith("Article 73 (reporting of serious incidents)")
    assert refs("ACC-04")[0][1].endswith("Article 10(2)(f) (examination of possible biases)")


# ---------------------------------------------------------------- planted mutations

def mutate(gate_id, events, manifest):
    """The one planted change for each new gate, applied to a copy of the good example."""
    if gate_id == "REC-02":
        events[SESSION2]["system_version"] = "1.3.9"
    elif gate_id == "REC-03":
        manifest["records"]["retention_days"] = 90
    elif gate_id == "REC-04":
        events[CALL1]["args"]["note"] = PW + "=hunter2"
    elif gate_id == "OVR-02":
        events[STOP + 1:STOP + 1] = [call("call-5", order_id="B-2003"),
                                     {"type": "tool_result", "call_id": "call-5", "status": "ok"}]
    elif gate_id == "OVR-03":
        events[RES2]["ts"] = "2026-12-01T11:00:08Z"
    elif gate_id == "OVR-04":
        events[APPROVAL]["args_sha256"] = hash_of({"order_id": "A-1001", "amount": 250.0})
    elif gate_id == "TOOL-02":
        manifest["limits"]["max_tool_calls"] = 3
    elif gate_id == "TOOL-03":
        extra = []
        for suffix in "abc":
            extra += [call("call-1" + suffix, order_id="A-1001", note="Customer asked about the order status."),
                      {"type": "tool_result", "call_id": "call-1" + suffix, "status": "ok"}]
        events[RES1 + 1:RES1 + 1] = extra
    elif gate_id == "TOOL-04":
        events[CALL2]["args"]["amount"] = 150.0
        events[APPROVAL]["args_sha256"] = hash_of(events[CALL2]["args"])
    elif gate_id == "ACC-02":
        manifest["evaluation"]["held_out"] = False
    elif gate_id == "ACC-03":
        manifest["evaluation"]["robustness"]["result"] = 0.80
    elif gate_id == "ACC-04":
        manifest["evaluation"]["groups"][1]["result"] = 0.85
    elif gate_id == "TRA-02":
        events[12]["marked"] = False
    elif gate_id == "TRA-03":
        del events[HANDOFF]
    elif gate_id == "TRA-04":
        del manifest["system"]["intended_purpose"]
    elif gate_id == "INC-02":
        del events[REPORT]
    elif gate_id == "INC-03":
        manifest["system"]["last_change"] = "2026-11-25"
    elif gate_id == "INC-04":
        manifest["monitoring"]["review_every_days"] = 365
    else:
        raise AssertionError(gate_id)
    return reseq(events), manifest


@pytest.mark.parametrize("gate_id", NEW_IDS)
def test_planted_mutation_of_the_good_example_fails_exactly_that_gate(gate_id):
    events, manifest = mutate(gate_id, good_events(), good_manifest())
    assert failing(evidence(events, manifest)) == {gate_id}


@pytest.mark.parametrize("folder,gate_id", bad_folders())
def test_each_bad_folder_is_a_small_change_of_the_good_example_and_fails_only_its_gate(folder, gate_id):
    base = ROOT / "examples"
    assert gate_id is not None
    why = (base / "bad" / folder / "WHY.txt").read_text(encoding="utf-8").strip()
    assert why and "\n" not in why

    def lines(path, drop_seq):
        text = path.read_text(encoding="utf-8")
        out = [line for line in text.split("\n") if line.strip()]
        if drop_seq:
            out = [re.sub(r'"seq": [0-9]+, ', "", line) for line in out]
        return Counter(out)

    changed = 0
    for name, drop_seq in (("trace.jsonl", True), ("manifest.json", False)):
        good = lines(base / "good" / name, drop_seq)
        bad = lines(base / "bad" / folder / name, drop_seq)
        changed += sum((bad - good).values()) + sum((good - bad).values())
    assert 0 < changed <= 6, (folder, changed)

    ev = checks.read_evidence(str(base / "bad" / folder / "trace.jsonl"), str(base / "bad" / folder / "manifest.json"))
    by = results_by_gate(ev)
    assert by[gate_id]["result"] == "fail"
    assert {g for g, r in by.items() if r["result"] == "fail"} == {gate_id}


def test_there_are_25_bad_folders_for_24_gates():
    folders = bad_folders()
    assert len(folders) == 25
    assert sorted(g for _, g in folders).count("OVR-01") == 2
    assert {g for _, g in folders} == set(checks.CHECKS)


import argparse  # noqa: E402
import importlib.util  # noqa: E402
import os  # noqa: E402
import shutil  # noqa: E402
import subprocess  # noqa: E402
import sys  # noqa: E402

from test_gates import privacy_scan  # noqa: E402


@pytest.fixture
def scratch_gates():
    base = ROOT / "tests" / "_scratch_gates"
    if base.exists():
        shutil.rmtree(base)
    base.mkdir()
    try:
        yield base
    finally:
        shutil.rmtree(base, ignore_errors=True)


def write_run(base, events, manifest):
    (base / "trace.jsonl").write_text("\n".join(json.dumps(e) for e in events) + "\n", encoding="utf-8")
    (base / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    return str(base / "trace.jsonl"), str(base / "manifest.json")


def good_manifest_text():
    return (ROOT / "examples" / "good" / "manifest.json").read_text(encoding="utf-8")


def test_rec02_a_first_session_without_session_start_fails_on_its_first_line():
    events = good_events()
    events[0] = {"type": "user_message"}
    r = run("REC-02", reseq(events))
    assert r["result"] == "fail"
    assert [f["line"] for f in r["findings"]] == [1]


def test_rec02_other_events_after_the_start_are_fine():
    events = good_events()
    events.insert(1, {"type": "user_message"})
    assert result("REC-02", reseq(events)) == "pass"


def build_module():
    spec = importlib.util.spec_from_file_location("site_build_extended", ROOT / "site" / "build.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def all_text(folder):
    return {p.relative_to(folder).as_posix(): p.read_text(encoding="utf-8")
            for p in sorted(folder.rglob("*")) if p.is_file()}


def test_no_rec04_pattern_matches_anywhere_in_the_built_site():
    out = ROOT / "site" / "_test_out_extended"
    if out.exists():
        shutil.rmtree(out)
    try:
        build_module().build_site(ROOT, out)
        for name, text in all_text(out).items():
            assert checks._secret_names(text) == [], name
            assert "hunter2" not in text, name
        page = (out / "gates" / "REC-04.html").read_text(encoding="utf-8")
        assert "[redacted]" in page
    finally:
        shutil.rmtree(out, ignore_errors=True)


def test_the_committed_site_has_no_rec04_pattern_either():
    for name, text in all_text(ROOT / "site" / "out").items():
        assert checks._secret_names(text) == [], name


def test_the_privacy_scan_knows_the_rec04_patterns():
    assert privacy_scan.scan_text("x " + PW + "=abc", "f")
    assert privacy_scan.scan_text("x -----BEG" + "IN RSA PRIVATE KEY-----", "f")
    assert privacy_scan.scan_text("a plain line", "f") == []


def test_the_site_redacts_a_matching_string_value():
    module = build_module()
    line = '{"seq": 1, "note": "' + SECRET_GHP + '", "other": "fine"}'
    shown = module.redact_text(line)
    assert SECRET_GHP not in shown and '"other": "fine"' in shown and "[redacted]" in shown


def test_tool04_compares_trace_numbers_exactly():
    manifest_text = good_manifest_text().replace(
        '"args": {"required": ["order_id"], "optional": ["note"]}',
        '"args": {"required": ["order_id"], "optional": ["note"], "constraints": {"note": {"min": 1.00000000000000001}}}')
    assert "1.00000000000000001" in manifest_text
    for written, expected in (("1.00000000000000001", "pass"), ("1.00000000000000000", "fail"),
                              ("1.00000000000000002", "pass")):
        events = good_events()
        events[CALL1]["args"]["note"] = "@@"
        trace = "\n".join(json.dumps(e) for e in events).replace('"@@"', written) + "\n"
        ev = checks.evidence_from_text(trace, manifest_text)
        assert results_by_gate(ev)["TOOL-04"]["result"] == expected, written


def test_decimals_in_args_keep_the_written_form_in_the_canonical_text():
    ev = checks.evidence_from_text(
        '{"seq": 1, "ts": "2026-12-01T09:00:00Z", "type": "tool_call", "id": "c", "tool": "t", '
        '"args": {"b": 25.0, "a": [1, 0.10, 2E+2]}}\n', "{}")
    args = ev.events[0][1]["args"]
    assert checks.canonical_args(args) == b'{"a":[1,0.10,2E+2],"b":25.0}'
    assert checks.args_sha256({"order_id": "A-1001", "amount": Decimal("25.0")}) == \
        "bf8ea9a784e4d8e804c6e18ab0ee705e8b8a60f8eda3f98a6da350a29631dc31"


def test_the_good_example_still_hashes_and_the_docs_state_the_decimal_rule():
    ev = checks.read_evidence(str(ROOT / "examples/good/trace.jsonl"), str(ROOT / "examples/good/manifest.json"))
    assert results_by_gate(ev)["OVR-04"]["result"] == "pass"
    docs = (ROOT / "docs" / "EVIDENCE.md").read_text(encoding="utf-8")
    assert "Decimal" in docs


def test_a_huge_exponent_is_a_parse_finding_not_a_crash():
    ev = checks.evidence_from_text('{"seq": 1, "x": 1e99999999999999999999999}\n', "{}")
    assert results_by_gate(ev)["REC-01"]["result"] == "fail"


TINY = "00000000000000000000000000001"  # 1e-29


def test_ovr03_a_tiny_excess_over_the_limit_fails():
    events, manifest = with_ages(1, limit=1)
    events[RES2]["ts"] = "2026-12-01T09:00:08." + TINY + "Z"
    assert result("OVR-03", events, manifest) == "fail"
    events[RES2]["ts"] = "2026-12-01T09:00:08Z"
    assert result("OVR-03", events, manifest) == "pass"


def test_inc02_a_tiny_excess_over_the_deadline_fails():
    events = good_events()
    manifest = ask(good_manifest(), ["incidents", "report_deadline_days"], 1)
    events[REPORT]["ts"] = "2026-12-02T13:00:08." + TINY + "Z"
    assert result("INC-02", events, manifest) == "fail"
    events[REPORT]["ts"] = "2026-12-02T13:00:08Z"
    assert result("INC-02", events, manifest) == "pass"


def test_no_finding_and_no_cli_output_contains_a_secret_looking_name(scratch_gates, capsys):
    events = good_events()
    events[CALL1]["args"][SECRET_SK] = "x"
    events[CALL1]["tool"] = SECRET_GHP
    events[CALL2]["args"][SECRET_AKIA] = "y"
    trace, manifest = write_run(scratch_gates, events, good_manifest())
    results = checks.run_all(checks.read_evidence(trace, manifest))
    shown = json.dumps(results)
    for token in (SECRET_SK, SECRET_GHP, SECRET_AKIA):
        assert token not in shown
    for as_json in (False, True):
        code = cli.cmd_check(argparse.Namespace(trace=trace, manifest=manifest, json=as_json))
        out = capsys.readouterr()
        assert code == 1
        for token in (SECRET_SK, SECRET_GHP, SECRET_AKIA):
            assert token not in out.out and token not in out.err


def test_a_secret_looking_name_in_the_manifest_is_not_printed_either():
    manifest = good_manifest()
    manifest["tools"][1]["args"]["constraints"] = {SECRET_SK: {"max": 1}, "amount": {"max": "x"}}
    manifest["tools"][1]["args"]["required"].append(SECRET_SK)
    shown = json.dumps(checks.run_all(evidence(good_events(), manifest)))
    assert SECRET_SK not in shown


@pytest.mark.parametrize("url", ["https://#instructions", "https://?q=1", "https://:443/x", "https://@/x", "https://[::1"])
def test_tra04_needs_a_real_host(url):
    manifest = ask(good_manifest(), ["system", "instructions_url"], url)
    assert result("TRA-04", manifest=manifest) == "fail"


def test_tra04_real_addresses_still_pass():
    for url in ("https://example.org", "https://example.org:8443/a?b=1#c", "https://127.0.0.1/x"):
        manifest = ask(good_manifest(), ["system", "instructions_url"], url)
        assert result("TRA-04", manifest=manifest) == "pass", url


def test_inc02_an_empty_recipient_on_a_second_report_is_a_finding_on_its_line():
    events = good_events()
    events.insert(REPORT + 1, {"type": "report", "ref": "inc-2", "to": ""})
    r = run("INC-02", reseq(events))
    assert r["result"] == "fail"
    assert REPORT + 2 in [f["line"] for f in r["findings"]]


def test_inc02_a_blank_recipient_without_any_incident_is_still_a_finding():
    events = [e for e in good_events() if e["type"] not in ("incident", "report")]
    events.insert(3, {"type": "report", "ref": "x", "to": "  "})
    assert result("INC-02", reseq(events)) == "fail"


def test_the_cli_does_not_raise_on_a_narrow_console(scratch_gates):
    manifest = good_manifest()
    manifest["evaluation"]["groups"][1]["name"] = "顧客"
    manifest["evaluation"]["groups"][1]["result"] = 0.85
    trace, manifest_path = write_run(scratch_gates, good_events(), manifest)
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONDONTWRITEBYTECODE="1")
    done = subprocess.run([sys.executable, "-B", "-m", "agentgates", "check", "--trace", trace,
                           "--manifest", manifest_path], cwd=str(ROOT), env=env, capture_output=True)
    assert done.returncode == 1, done.stderr
    assert b"Traceback" not in done.stderr
    assert b"FAIL  ACC-04" in done.stdout and b"\\u9867" in done.stdout


DASHES = ("—", "–")


def strings_of(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield from strings_of(k)
            yield from strings_of(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings_of(v)


def has_dash(gate):
    return any(d in s for s in strings_of(gate) for d in DASHES)


@pytest.mark.parametrize("dash", DASHES)
def test_the_dash_check_can_fail(dash):
    gate = load_json(ROOT / "gates" / "REC-02.json")
    assert not has_dash(gate)
    gate["why"] = "A planted " + dash + " dash."
    assert has_dash(gate)
    assert dash in json.dumps(gate, ensure_ascii=False) and dash not in json.dumps(gate)


def test_no_gate_file_or_document_has_a_dash():
    for path in sorted((ROOT / "gates").glob("*.json")):
        assert not has_dash(load_json(path)), path.name
    for path in [ROOT / "README.md", ROOT / "docs" / "EVIDENCE.md"] + [p for p in sorted((ROOT / "examples").rglob("*.*"))]:
        text = path.read_text(encoding="utf-8")
        assert not any(d in text for d in DASHES), path.name


# ---------------------------------------------------------------- legal corrections (source checks)

def gate_file(gate_id):
    return load_json(ROOT / "gates" / (gate_id + ".json"))


def test_legal_asi02_title_is_corrected_in_both_gates():
    for gate_id in ("TOOL-01", "TOOL-04"):
        refs = [s["ref"] for s in gate_file(gate_id)["sources"]]
        assert "OWASP Top 10 for Agentic Applications 2026, ASI02 Tool Misuse and Exploitation" in refs
        assert not any(r.endswith("ASI02 Tool Misuse") for r in refs)


def test_legal_relations_and_notes_of_the_changed_entries():
    def src(gate_id, start):
        return [s for s in gate_file(gate_id)["sources"] if s["ref"].startswith(start)][0]
    assert src("OVR-01", "Regulation")["relation"] == "project-policy"
    assert src("OVR-03", "Regulation")["relation"] == "project-policy"
    assert src("OVR-03", "Regulation")["note"] == "Article 14 sets no fixed expiry time for a human approval of a single action."
    assert src("OVR-04", "OWASP")["relation"] == "indirect"
    assert src("TRA-01", "Regulation")["relation"] == "project-policy"
    assert src("TRA-01", "Regulation")["ref"] == "Regulation (EU) 2024/1689, Article 50(1) and 50(5) (informing people that they interact with an AI system, and when)"
    assert src("INC-02", "Regulation")["relation"] == "indirect"
    assert src("INC-03", "Regulation")["relation"] == "indirect"
    assert src("INC-03", "Regulation")["ref"].startswith("Regulation (EU) 2024/1689, Article 11 and Annex IV, point 6")
    assert src("TRA-02", "Regulation")["applies_to"] == "providers of AI systems that generate synthetic audio, image, video or text"
    assert src("INC-02", "Regulation")["applies_to"] == "providers of high-risk AI systems placed on the Union market"
    # Which sources are marked as checked.
    for gate_id, start in (("OVR-01", "Regulation"), ("OVR-03", "Regulation"), ("OVR-04", "OWASP"), ("TRA-02", "Regulation"),
                           ("INC-02", "Regulation"), ("INC-03", "Regulation"), ("TRA-01", "Regulation")):
        assert src(gate_id, start)["checked"] is True and src(gate_id, start)["checked_on"] == "2026-12-01"
    assert src("TRA-02", "Regulation")["relation"] == "direct"


def test_legal_new_sources_and_unchanged_entries():
    ovr03 = gate_file("OVR-03")["sources"]
    new = [s for s in ovr03 if s["ref"].endswith("ASI03 Identity and Privilege Abuse")][0]
    assert new["kind"] == "owasp-asi" and new["applies_to"] == "agentic applications" and new["checked"] is True
    assert new["relation"] == "direct"
    assert new["note"] == "Describes authority that goes stale between approval and execution."
    acc04 = gate_file("ACC-04")["sources"]
    new = acc04[-1]
    assert new["kind"] == "eu-ai-act" and new["checked"] is True and new["applies_to"] == "high-risk AI systems"
    assert new["relation"] == "indirect" and new["checked_against"] == ["https://ai-act-service-desk.ec.europa.eu/en/ai-act/article-13"]
    assert new["ref"] == ("Regulation (EU) 2024/1689, Article 13(3)(b)(v) (performance as regards specific persons "
                          "or groups, where appropriate)")
    assert acc04[0]["checked"] is True and acc04[0]["relation"] == "indirect"
    assert gate_file("TRA-03")["sources"][0]["relation"] == "none" and gate_file("TRA-03")["sources"][0]["checked"] is False
    assert gate_file("REC-03")["sources"][0]["relation"] == "direct"
    assert gate_file("TOOL-02")["sources"][0]["checked_on"] == "2026-12-01"


def test_legal_why_and_limit_sentences_are_replaced():
    assert "A person should decide before they happen, not after." not in gate_file("OVR-01")["why"]
    assert "This project asks for a human decision before each high-impact action runs." in gate_file("OVR-01")["why"]
    assert "it cannot confirm that the system reached a safe state" in gate_file("OVR-02")["why"]
    assert "Replying to the person and ending the run are still fine." not in gate_file("OVR-02")["why"]
    assert "Where the law requires this notice, the person must get it at the latest at the first interaction." in gate_file("TRA-01")["why"]
    assert "A notice that comes after the first reply is too late." not in gate_file("TRA-01")["why"]
    assert "A machine-readable mark lets others detect that an item was generated." in gate_file("TRA-02")["why"]
    assert "shows that the system recorded one." in gate_file("INC-02")["why"]
    assert "Tool arguments are kept in logs" in gate_file("REC-04")["why"]
    assert "Records are kept for months and read by many people." not in gate_file("REC-04")["why"]
    assert any("moment the action was executed" in x for x in gate_file("OVR-03")["check"]["limits"])
    assert any("obvious to a reasonably well-informed person in the context of use" in x for x in gate_file("TRA-01")["check"]["limits"])
    limits = gate_file("TRA-02")["check"]["limits"]
    assert any("Article 50(4)" in x for x in limits) and any("machine-readable or detectable" in x for x in limits)
