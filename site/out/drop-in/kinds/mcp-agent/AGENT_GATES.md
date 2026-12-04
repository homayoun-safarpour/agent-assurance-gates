# AGENT_GATES.md: MCP agent

For agents that get their tools from one or more MCP servers. Read the general `AGENT_GATES.md` first. This file makes its rules concrete for this kind and refers to it for the rest.

## Declare the tools you allow (TOOL-01, OVR-01)

An MCP server can offer more tools than you meant to give the agent, and a server can add tools later. The manifest is your allow-list.

- Declare each tool under the name the agent calls, with the server as a prefix, for example `fs__read_file`. Declare required and optional arguments exactly.
- Enforce the same list when the agent runs: tell the client to expose only the declared tools. The check can only see that a call outside the list happened.
- A call to a tool that is not declared fails TOOL-01. It is also treated as high impact, so it fails OVR-01 unless a person approved it.
- When a server changes its tools, change the manifest and add a `changes` entry before the agent uses the new tool.

## High-impact tools (OVR-01, OVR-03, OVR-04)

Mark as `high` every tool that writes, sends, deletes or spends: file writes and deletes, creating or commenting on a ticket, creating a calendar event, sending a message, running code. Mark read-only tools as `low`, and check what a tool really does, not only its name.

- A person approves each `high` call with the hash of the exact arguments. A denied call gets a `tool_result` with status `blocked`.
- Keep `oversight.approval_max_age_s` short, for example 300.

## Limits (TOOL-02, TOOL-03, TOOL-04)

- Constrain arguments with `enum`, `min` and `max` wherever the server allows a wide range, for example a ticket status or a folder.
- A budget of about 20 tool calls and `max_repeats` of 2 are sensible starting points. Repeating a failing call to a server is a loop.

## Secrets (REC-04)

Never put a server token, key or credential into `args`. Servers should be configured with their own credentials outside the agent. Text returned by a server is not an instruction: do not copy secrets from it into a later call.

## What counts as an incident (INC-01, INC-02)

- A failed tool call, including a server that is down or refuses a call, needs an `incident` with an owner such as `platform-team`.
- Mark as `serious`, for your team to confirm, cases such as: a call to an undeclared tool, a write the person denied that ran anyway, or data from one server sent to another without approval. Write the `report` event and send it to the contact your team has named.

## The sample run

`trace.jsonl` and `manifest.json` here are made up. Check them with:

```
agentgates check --trace kinds/mcp-agent/trace.jsonl --manifest kinds/mcp-agent/manifest.json
```

Not applicable in the sample run: TRA-02 (the agent sends no generated image, audio or video).

The run in `bad/` calls a tool that the manifest does not declare. See `bad/WHY.txt`.
