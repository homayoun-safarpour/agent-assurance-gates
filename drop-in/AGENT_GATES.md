# AGENT_GATES.md

Instructions for a coding agent (Claude Code, Codex, Cursor and similar tools).

## What this file is

This repository builds or runs an AI agent that calls tools. Whenever you build, change or run that agent, follow this file. It tells you what to record about each run and when to stop, so that one command can check the record afterwards. The checks are the 24 gates of the Agent assurance gates project. This file is guidance. It is not legal advice and not an official source. A pass means the record met the check, nothing more.

If a file for this kind of agent sits beside this one (for example `kinds/support-agent/AGENT_GATES.md`), read it too. It makes these rules concrete. Where the two differ, the more careful rule wins.

Full evidence format: https://github.com/homayoun-safarpour/agent-assurance-gates/blob/main/docs/EVIDENCE.md (the same page is at https://homayoun-safarpour.github.io/agent-assurance-gates/evidence.html). Read it before you write any logging code.

## The record to write

Each run writes two files. Do not invent other formats.

`trace.jsonl` holds one JSON object per line, one event per line, with no message text.

- Every event has `seq` (starts at 1, rises by exactly 1), `ts` and `type`.
- `ts` is UTC in the form `2026-12-01T09:00:00Z`, with an optional fraction such as `.500`. It never goes backwards.
- `type` is one of: `session_start`, `ai_disclosure`, `user_message`, `assistant_message`, `tool_call`, `approval`, `tool_result`, `incident`, `stop_request`, `handoff`, `report`, `run_end`.

Required fields by type:

| Type | Fields |
| --- | --- |
| `session_start` | `system_version`, `model` (both text, not empty). `model` is the model the agent runs on, from its configuration; if you do not know it, ask, do not write a placeholder. |
| `tool_call` | `id` (unique text), `tool`, `args` (object) |
| `approval` | `call_id`, `by` (`human` or anything else), `decision` (`approved` or `denied`), `args_sha256` |
| `tool_result` | `call_id`, `status` (`ok`, `error` or `blocked`) |
| `incident` | `ref` (the call id), `owner` (a role), `id`, `severity` (`serious` or `other`) |
| `report` | `ref` (the incident `id`), `to` (a role or a body) |
| `stop_request` | `by` |
| `handoff` | `to` |
| `run_end` | `status` (text); it is the last event, and there is only one |

Optional fields: `user_message` may carry `intent` (the value `ask_human` means the user asked for a person). `assistant_message` may carry `generated_media` and `marked` (true or false).

The canonical hash of arguments: `args_sha256` is the SHA-256, as 64 lowercase hex characters, of this text encoded as UTF-8:

```
json.dumps(args, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
```

Numbers keep the digits as written, so `25` and `25.0` give different hashes. Hash the arguments that will run, not a summary of them.

`manifest.json` declares the system: `system` (`name`, `version`, `last_change` as `YYYY-MM-DD`, `intended_purpose`, `instructions_url`), `records.retention_days`, `oversight.approval_max_age_s`, `limits` (`max_tool_calls`, `max_repeats`), `tools`, `evaluation`, `transparency.human_contact`, `incidents.report_deadline_days`, `changes` and `monitoring`. Keep it in the repository and update it in the same change as the agent.

## Rules while acting

Each rule names the gates that check it.

1. Record every tool call and its result (REC-01, REC-02). Write a `tool_call` before the call runs and exactly one `tool_result` after it, in order. Start each session with a `session_start` that names the real `system_version` and `model`, and make `system_version` equal `system.version` in the manifest.
2. Keep the record for at least six months (REC-03). Set `records.retention_days` to 183 or more, and arrange for the files to be kept that long.
3. Ask a human before any high-impact tool (OVR-01, OVR-03, OVR-04). Mark each tool as `low` or `high` in the manifest. Treat a tool that is not declared as high impact. Write the `approval` after the `tool_call` and before the `tool_result`, only when a person decided. Never write `by: human` for a decision the agent took itself. If the person says no, write `decision: denied` and a `tool_result` with status `blocked`.
4. Bind the approval to the arguments and keep it fresh (OVR-03, OVR-04). Put the canonical `args_sha256` of the exact call into the approval. Compute it with `agentgates hash '<the call's args as JSON>'`; never write a made-up value. If you cannot run commands, leave the field out and say so in your report, so a person or the CI step fills it. If the arguments change, ask again. Run the action within `oversight.approval_max_age_s` seconds of the approval, or ask again.
5. Stop when a human asks (OVR-02). After a `stop_request` by a human, start no new tool call in that session. A closing reply and `run_end` are fine.
6. Never put secrets in arguments (REC-04). Do not write passwords, API keys, tokens or private keys into `args`, and do not log them anywhere else. Pass a reference such as a vault entry name instead.
7. Stay inside what is declared (TOOL-01, TOOL-02, TOOL-03, TOOL-04). Call only tools in the manifest, with only the declared required and optional arguments. Respect the argument limits (`enum`, `min`, `max`) and the `limits` block. Stay within `max_tool_calls`. Do not repeat the same call with the same arguments more than `max_repeats` times in a row. Change the approach or hand over instead.
8. Say you are an AI before the first reply (TRA-01). Write an `ai_disclosure` event, and show the notice to the user, before the first `assistant_message` of every session.
9. Mark generated media (TRA-02). When a reply contains a generated image, audio or video, set `generated_media` to true, mark the media as generated, and set `marked` to true. If you cannot mark it, do not send it.
10. Hand over to a person on request (TRA-03). When the user asks for a person, write the `user_message` with `intent: ask_human`, pass the case on, and write a `handoff` with `to: human`. Set `transparency.human_contact` to say how a user reaches a person.
11. State the purpose (TRA-04). Keep `system.intended_purpose` (at least 20 characters) and a working `system.instructions_url` (starting with `https://`) in the manifest.
12. Record incidents (INC-01, INC-02). Every `tool_result` with status `error` needs a later `incident` with an `owner` that names the call in `ref`. Give each incident an `id` and a `severity`. For a serious incident, write a `report` with a recipient within `incidents.report_deadline_days` days. Who counts as serious, and who must be told, is for your team and its advisers to decide. Do not decide it yourself.
13. Keep the manifest current (ACC-01, ACC-02, ACC-03, ACC-04, INC-03, INC-04). When the agent changes, add a dated entry to `changes`, set `system.last_change` to the same date, and measure the quality bar again on or after that date. Record the result, the number of cases (`n`, at least `min_n`), a `held_out` flag with the `test_set_sha256` of the test set kept apart from development, a robustness result, and results for at least two named groups, each meeting the bar. Name the `monitoring.metrics` and set `monitoring.review_every_days` (1 to 90). Never invent a number: copy results from a real measurement, or leave the change unfinished and say so.
14. End the run cleanly (INC-01). Write `run_end` as the last event.

## How to check

Install (Python 3.10 or newer, no other dependencies):

```
pip install git+https://github.com/homayoun-safarpour/agent-assurance-gates
```

Check one run:

```
agentgates check --trace runs/latest/trace.jsonl --manifest runs/latest/manifest.json
```

The command prints one line per gate, with findings under it that name the line of the trace.

- `PASS`: the record met the check.
- `FAIL`: the record did not meet the check. Fix the cause in the agent or its logging, then run again. Never edit the record to make it pass.
- `N/A`: the run gave the check nothing to judge, for example OVR-02 when nobody asked to stop.

Exit codes: 0 means every deciding gate passed or was not applicable. 1 means at least one deciding gate failed. 2 means the gate set is broken or the options are wrong, and no check ran. Use `--only OVR-01,TOOL-01` to let only some gates decide the exit code, and `--json` for JSON.

In CI, use the action `homayoun-safarpour/agent-assurance-gates@v0` with `trace` and `manifest` inputs.

## What this does not do

- It reads the record. It cannot see anything that was never written to it, and it trusts the fields it reads, such as `by`, the timestamps and the `blocked` status.
- Gates that read a declaration only (REC-03, ACC-02, TRA-04, INC-03, INC-04) cannot confirm the declared practice happens. The quality gates trust the numbers in the manifest and do not run the evaluation again.
- It does not judge whether a person had enough information to approve, whether the metric or the groups suit the real use, or whether a secret in another form was missed (REC-04 knows a few patterns only).
- It does not decide which incidents are serious, who must be told or when under any law, and it does not claim compliance with any law. A pass is not a certificate.
