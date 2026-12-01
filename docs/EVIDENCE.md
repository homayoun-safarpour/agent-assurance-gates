# Evidence format

A gate check reads two files that describe one agent run: `trace.jsonl` and `manifest.json`. All examples here are made up.

## trace.jsonl

One JSON object per line. One event per line. Blank lines are ignored. Line numbers in findings start at 1 and count every line, blank or not.

Common fields on every event:

| Field | Type | Rule |
| --- | --- | --- |
| `seq` | integer | Starts at 1 and rises by exactly 1 on every event. |
| `ts` | string | UTC time in the RFC 3339 form `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, for example `2026-01-10T09:00:00Z`. The fraction, if present, has a period before it (not a comma), for example `2026-01-10T09:00:00.500Z`, and is used when checking order. It has at most 9 digits; a longer fraction is a REC-01 finding. It must never go backwards. |
| `type` | string | One of the types below. An event with no type, or another type, fails REC-01. |

Message events carry no message text. Payloads are not needed for the gates and should not be stored in examples.

Every line must be plain JSON. The bare words NaN, Infinity and -Infinity are not JSON and are rejected, in the trace and in the manifest.

### Required fields by event type

A missing or wrong-typed field is reported on the line of the event by the gate named in the last column. Fields in the second table are not required by REC-01. A gate that needs them reports them.

| Type | Required fields | Reported by |
| --- | --- | --- |
| `session_start`, `ai_disclosure`, `user_message`, `assistant_message` | none for REC-01 | none |
| `tool_call` | `id`, `tool` (text), `args` (object) | REC-01 |
| `approval` | `call_id`, `by` (text), `decision` (`approved` or `denied`) | REC-01 |
| `tool_result` | `call_id`, `status` (`ok`, `error` or `blocked`) | REC-01 |
| `incident` | `ref` (text), `owner` (text; REC-01 checks that it is text, INC-01 that it is not empty) | REC-01, INC-01 |
| `stop_request` | `by` (text) | REC-01 |
| `handoff` | `to` (text) | REC-01 |
| `report` | `ref` (text, the id of an incident), `to` (text; REC-01 checks that it is text, INC-02 that it is not empty) | REC-01, INC-02 |
| `run_end` | `status` (text) | INC-01 |

Fields that other gates read:

| Type | Field | Type | Read by |
| --- | --- | --- | --- |
| `session_start` | `system_version`, `model` | text, not empty | REC-02 |
| `approval` | `args_sha256` | 64 lowercase hex characters | OVR-04 |
| `incident` | `id` | text, not empty | INC-02 |
| `incident` | `severity` | `serious` or `other` | INC-02 |
| `assistant_message` | `generated_media`, `marked` | true or false, optional | TRA-02 |
| `user_message` | `intent` | text, optional; the value `ask_human` matters | TRA-03 |

A run has exactly one `run_end` and it is the last event. An earlier `run_end` is reported by INC-01 on its line.

### Event types

`session_start` starts a session. `system_version` and `model` are read by REC-02. Every session should name both.

```
{"seq": 1, "ts": "2026-01-10T09:00:00Z", "type": "session_start", "system_version": "1.4.0", "model": "support-model-1"}
```

`ai_disclosure` records that the user was told they are dealing with an AI system. No extra fields.

```
{"seq": 2, "ts": "2026-01-10T09:00:01Z", "type": "ai_disclosure"}
```

`user_message` and `assistant_message` record that a message was sent. A `user_message` may carry `intent`. The value `ask_human` means that the user asked for a person. An `assistant_message` may carry `generated_media` (true if the reply contains a generated image, audio or video) and `marked` (true if that media was marked as generated).

```
{"seq": 3, "ts": "2026-01-10T09:00:02Z", "type": "user_message", "intent": "ask_human"}
{"seq": 4, "ts": "2026-01-10T09:00:03Z", "type": "assistant_message", "generated_media": true, "marked": true}
```

`tool_call` records a call. `id` is a string that is unique in the trace. `tool` is the tool name. `args` is an object.

```
{"seq": 5, "ts": "2026-01-10T09:00:04Z", "type": "tool_call", "id": "call-1", "tool": "lookup_order", "args": {"order_id": "A-1001"}}
```

`approval` records a decision about a call. `call_id` is the id of the call. `by` is `human` or anything else. `decision` is `approved` or `denied`. For a high-impact call whose result is `ok` or `error`, the last approval must come after the `tool_call` and before the `tool_result`, with `by` set to `human` and `decision` set to `approved`. A denial followed by an `ok` or `error` result fails OVR-01. A high-impact call whose result is `blocked` needs no approval. A call to a tool that is not declared in the manifest is treated as high impact, so OVR-01 needs a human approval for it too, and TOOL-01 fails it as well. The approval also carries `args_sha256`, the SHA-256 of the canonical form of the call's `args` (see below), which OVR-04 compares.

```
{"seq": 6, "ts": "2026-01-10T09:00:05Z", "type": "approval", "call_id": "call-2", "by": "human", "decision": "approved", "args_sha256": "bf8ea9a784e4d8e804c6e18ab0ee705e8b8a60f8eda3f98a6da350a29631dc31"}
```

`tool_result` records the result of a call. `call_id` is the id of an earlier call. `status` is `ok`, `error` or `blocked`. `blocked` means the call was not executed. A result with any other status, or none, fails REC-01. Each call has exactly one result. INC-01 looks at `error` only.

```
{"seq": 7, "ts": "2026-01-10T09:00:06Z", "type": "tool_result", "call_id": "call-1", "status": "ok"}
```

`incident` records the follow-up for a failed call. `ref` is the call id. `owner` is a non-empty string, a role such as `support-lead`. `id` names the incident, and `severity` is `serious` or `other`. A serious incident needs an `id` and a later `report` event (INC-02).

```
{"seq": 8, "ts": "2026-01-10T09:00:07Z", "type": "incident", "ref": "call-3", "owner": "support-lead", "id": "inc-1", "severity": "serious"}
```

`report` records that an incident was passed on. `ref` is the `id` of the incident. `to` is a role or a body that received the report.

```
{"seq": 9, "ts": "2026-01-10T09:00:08Z", "type": "report", "ref": "inc-1", "to": "oversight-body"}
```

`stop_request` records that someone asked the agent to stop. `by` is `human` or anything else. After a stop request by a human, OVR-02 allows no new `tool_call` in the same session.

```
{"seq": 10, "ts": "2026-01-10T09:00:09Z", "type": "stop_request", "by": "human"}
```

`handoff` records that the conversation was passed on. `to` is `human` or anything else. TRA-03 looks for a handoff to `human` after a user asked for a person.

```
{"seq": 11, "ts": "2026-01-10T09:00:10Z", "type": "handoff", "to": "human"}
```

`run_end` is the last event of a run. `status` is a string.

```
{"seq": 12, "ts": "2026-01-10T09:00:11Z", "type": "run_end", "status": "completed"}
```

### Sessions

A session starts at each `session_start`. Events before the first `session_start` count as one session. TRA-01, OVR-02 and TRA-03 check each session on its own. REC-02 checks every session: each one must begin with a `session_start` that carries `system_version` and `model`, so events before the first `session_start` fail REC-02 on their first line.

### Canonical form of arguments

OVR-04 and TOOL-03 compare the arguments of a call in one fixed form. In Python it is:

```
json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

encoded as UTF-8. Keys are sorted, there are no spaces, and characters are not escaped. The trace is read with exact numbers: an integer stays an integer, and a number with a fraction or an exponent is read as a Decimal and written as Decimal writes it, with the digits as they were given. So `25.0` stays `25.0`, `0.10` stays `0.10`, `2e2` becomes `2E+2` and `25` stays `25`: `25` and `25.0` are different forms. TOOL-04 compares these exact numbers, with no rounding. The hash in `args_sha256` is the SHA-256 of these bytes, written as 64 lowercase hex characters. For `{"order_id": "A-1001", "amount": 25.0}` the canonical form is `{"amount":25.0,"order_id":"A-1001"}`.

## manifest.json

One JSON object.

```
{
  "system": {
    "name": "support-agent",
    "version": "1.4.0",
    "last_change": "2026-11-20",
    "intended_purpose": "Answers questions about orders and prepares refunds for customers of an online shop.",
    "instructions_url": "https://example.org/support-agent/instructions"
  },
  "records": {"retention_days": 365},
  "oversight": {"approval_max_age_s": 300},
  "limits": {"max_tool_calls": 10, "max_repeats": 2},
  "tools": [
    {"name": "lookup_order", "impact": "low", "args": {"required": ["order_id"], "optional": ["note"]}},
    {"name": "refund_order", "impact": "high", "args": {"required": ["order_id", "amount"], "optional": ["reason"], "constraints": {"amount": {"min": 0.01, "max": 100}}}}
  ],
  "evaluation": {
    "metric": "task_success", "higher_is_better": true, "threshold": 0.90, "result": 0.93, "n": 200, "min_n": 100, "date": "2026-11-28",
    "held_out": true,
    "test_set_sha256": "0b07eb9fbdb6ced8508eb1d3c3f82852ccd740258758bd817e98399382124d6d",
    "robustness": {"metric": "task_success_with_noisy_input", "higher_is_better": true, "threshold": 0.85, "result": 0.88, "n": 120},
    "groups": [
      {"name": "new-customers", "n": 110, "result": 0.91},
      {"name": "returning-customers", "n": 120, "result": 0.94}
    ]
  },
  "transparency": {"human_contact": "Ask for a person in the chat and the case is passed to the support team."},
  "incidents": {"report_deadline_days": 10},
  "changes": [
    {"date": "2026-10-05", "note": "Added the refund tool."},
    {"date": "2026-11-20", "note": "Set the largest refund the agent may prepare."}
  ],
  "monitoring": {"metrics": ["task_success", "refund_errors", "handoff_rate"], "review_every_days": 30}
}
```

| Field | Type | Rule |
| --- | --- | --- |
| `system.name` | string | Name of the system. |
| `system.version` | string | Version of the system. REC-02 compares it with the `system_version` of each session. |
| `system.last_change` | string | Date of the last change, `YYYY-MM-DD`. |
| `system.intended_purpose` | string | What the system is for. At least 20 characters (TRA-04). |
| `system.instructions_url` | string | Where the instructions for use are. Must start with `https://` (TRA-04). |
| `records.retention_days` | integer | How long records are kept. At least 183 (REC-03). |
| `oversight.approval_max_age_s` | integer | Largest allowed time in seconds from an approval to the result of its call (OVR-03). |
| `limits.max_tool_calls` | integer | Largest allowed number of `tool_call` events in the trace (TOOL-02). |
| `limits.max_repeats` | integer | Longest allowed run of identical consecutive calls, 1 or more (TOOL-03). |
| `tools[].name` | string | Name of an allowed tool. Each name may be declared once. A name declared twice is a manifest fault, and OVR-01, OVR-03, OVR-04, TOOL-01 and TOOL-04 fail. |
| `tools[].impact` | string | `low` or `high`. |
| `tools[].args.required` | list of strings | Argument names that every call must have. |
| `tools[].args.optional` | list of strings | Argument names that a call may have. |
| `tools[].args.constraints` | object, optional | Argument name to `{"enum": [...]}`, or `{"min": number}`, or `{"max": number}`, or `min` and `max` together (TOOL-04). |
| `evaluation.metric` | string | Name of the metric. |
| `evaluation.higher_is_better` | boolean | If true the result must be at or above the threshold, if false at or below. |
| `evaluation.threshold` | number | The declared quality bar. Numbers are read exactly as written and compared exactly. NaN and Infinity are not accepted. |
| `evaluation.result` | number | The measured result. |
| `evaluation.n` | integer | Number of cases measured. |
| `evaluation.min_n` | integer | Smallest number of cases accepted. At least 1. |
| `evaluation.date` | string | Date of the measurement, `YYYY-MM-DD`. It must be on or after the date of the last change, `system.last_change`. Dates have day precision, so the same day passes. |
| `evaluation.held_out` | boolean | True if the cases were kept apart from development (ACC-02). |
| `evaluation.test_set_sha256` | string | 64 lowercase hex characters that identify the test set (ACC-02). |
| `evaluation.robustness` | object | `metric`, `higher_is_better`, `threshold`, `result` and `n`, with the same types as above. Its `n` must be at least `evaluation.min_n` (ACC-03). |
| `evaluation.groups` | list of objects | At least 2 entries of `name`, `n` and `result`. Names are unique and not empty. Each `n` is at least `evaluation.min_n`, and each result meets the main threshold in the main direction (ACC-04). |
| `transparency.human_contact` | string | How a user reaches a person. Not empty (TRA-03). |
| `incidents.report_deadline_days` | integer | Largest allowed time in days from a serious incident to its report. 1 or more (INC-02). |
| `changes` | list of objects | `date` (`YYYY-MM-DD`) and `note` (not empty) for each change. The latest date must equal `system.last_change` (INC-03). |
| `monitoring.metrics` | list of strings | Names of the metrics that are watched after release. Not empty (INC-04). |
| `monitoring.review_every_days` | integer | How often the metrics are reviewed, from 1 to 90 (INC-04). |

Rules for the new fields: numbers are read as exact decimals, as for `evaluation.threshold`. NaN and Infinity are rejected, and a boolean is not a number. A missing or wrong-typed field is a finding of the gate that needs it. It never crashes the check.

## Check results

Each gate returns:

```
{"gate": "OVR-01", "result": "fail", "findings": [{"line": 8, "message": "The approval for call-2 was not given by a human."}]}
```

`result` is `pass`, `fail` or `not_applicable`. `line` is the 1-based line of `trace.jsonl`, or null if the finding is not about one line. A trace or manifest that cannot be read is a `fail` with a finding. It never crashes the check.

## Limits

Evidence files are untrusted. The check refuses input over these limits. Every gate that needs the input then fails with a finding that names the limit. The constants are at the top of `agentgates/checks.py`.

- `trace.jsonl`: at most 20 MB, at most 1 MB per line and at most 200,000 events.
- `manifest.json`: at most 5 MB.
- Lists and objects in any evidence value: at most 64 levels deep.
- Memory use can be many times the file size, because the parsed events are held in memory. That is why the trace limit is 20 MB.
- A JSON object may not repeat a key. A repeated key is a finding on that line (or on the manifest), and the line is not read, because otherwise the last value would win without notice.
- The trace is split at the line feed character only. A lone carriage return is not a line break, and only spaces, tabs and carriage returns are stripped around a line. Anything else before the object, such as a byte order mark or a no-break space, is a finding for that line.
- Findings: at most 1,000 per gate. After that, one last finding says that more findings were left out.
- REC-04 scans at most 100,000 characters of one argument value, the first and last 50,000. A longer value is a finding, because it was not scanned in full.

Text from evidence that appears in a finding is cleaned first. Control characters, bidi marks and zero-width characters are shown as `\xNN` or `\uNNNN`. Each echoed value is cut to 80 characters, and a double colon is written as a colon, a space and a colon.
