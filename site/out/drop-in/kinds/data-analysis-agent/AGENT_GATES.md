# AGENT_GATES.md: data analysis agent

For agents that query data, draw charts, and export or share results. Read the general `AGENT_GATES.md` first. This file makes its rules concrete for this kind and refers to it for the rest.

## High-impact tools (OVR-01, OVR-03, OVR-04)

Mark as `high` every tool that writes data or moves it out of where it is kept: exporting a table, writing or overwriting a table, sharing a report or dashboard, scheduling a job, sending results by email. Mark read-only queries, table listings and charts as `low`, and make sure the database account the agent uses can only read. A manifest cannot make a write safe if the account can still write.

- A data owner or analyst approves each `high` call. The approval carries the hash of the exact table, row limit and destination.
- Reports can wait for review, so a longer `oversight.approval_max_age_s` such as 900 is reasonable. An export that runs after that time needs a new approval.

## Limits (TOOL-01, TOOL-02, TOOL-03, TOOL-04)

- Give every query a `max_rows` with a `max`, and every export a `row_limit` with a `max` and a destination `enum`. An export above its limit fails TOOL-04 even when a person approved it.
- A budget of about 20 tool calls and `max_repeats` of 2 are sensible starting points. A query that fails twice with the same text should be rewritten, not repeated.
- Keep personal or confidential tables out of the declared tools unless the manifest names them as a constraint.

## Secrets (REC-04)

Never put a connection string, key or token into a query or any other argument. Use a named connection.

## Generated charts (TRA-02)

A chart or image the agent generates is generated media. Set `generated_media` to true on the reply that contains it, mark the file as generated, and set `marked` to true.

## What counts as an incident (INC-01, INC-02)

- A failed query or tool call needs an `incident` with an owner such as `analytics-lead`.
- Mark as `serious`, for your team to confirm, cases such as: personal data in an export that was not meant to hold it, a share to a wider audience than approved, or a table changed by mistake. Write the `report` event and send it to the contact your team has named.

## The sample run

`trace.jsonl` and `manifest.json` here are made up. Check them with:

```
agentgates check --trace kinds/data-analysis-agent/trace.jsonl --manifest kinds/data-analysis-agent/manifest.json
```

Not applicable in the sample run: none.

The run in `bad/` exports far more rows than the declared limit. See `bad/WHY.txt`.
