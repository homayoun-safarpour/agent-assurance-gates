# AGENT_GATES.md: coding agent

For agents that read a repository, edit files, run commands and propose or push changes. Read the general `AGENT_GATES.md` first. This file makes its rules concrete for this kind and refers to it for the rest.

## High-impact tools (OVR-01, OVR-03, OVR-04)

Mark as `high` every tool that can change something that a review of the diff would not show: running a shell command, deleting a file or folder, pushing to a remote, installing packages, changing CI settings, opening or merging a pull request, calling a deployment or cloud tool. Mark reading, searching, editing a file inside the workspace and running the test suite as `low`.

- A developer approves each `high` call before it runs, and the approval carries the hash of the exact command and working folder. A changed command needs a new approval.
- A denied command gets a `tool_result` with status `blocked`. Do not run it by another route.
- Approvals can be a little older than in a chat, but keep `oversight.approval_max_age_s` short, for example 600.

## Limits (TOOL-01, TOOL-02, TOOL-03, TOOL-04)

- Constrain what can be constrained: `timeout_s` with a `max`, `force` with an `enum` of `[false]`, and branch names you allow.
- A budget of about 30 tool calls per task and `max_repeats` of 3 are sensible starting points. A command or a test run that fails the same way three times in a row is a loop: stop and report.
- Declare every tool, including the shell, with its arguments. Never add a tool to a running agent without a manifest change and a `changes` entry.

## Secrets (REC-04)

Never write a token, key or password into `args`, for example in a command line or an environment setting. Refer to a secret by name. If a command would print one, do not run it.

## Stopping and handover (OVR-02, TRA-03)

- When the developer says stop, start no new tool call, even to tidy up. Report the state of the workspace in the closing reply.
- When the developer asks for a person, hand the task back to the maintainers named in `transparency.human_contact`.

## What counts as an incident (INC-01, INC-02)

- A failed tool call needs an `incident` with an owner such as `repo-maintainer`. A failing test run is a result, not an incident, unless the tool itself failed.
- Mark as `serious`, for your team to confirm, cases such as: a command that touched files outside the workspace, a secret that reached the log, or a push to a branch the agent did not create. Write the `report` event and send it to the contact your team has named.

## The sample run

`trace.jsonl` and `manifest.json` here are made up. Check them with:

```
agentgates check --trace kinds/coding-agent/trace.jsonl --manifest kinds/coding-agent/manifest.json
```

Not applicable in the sample run: TRA-02 (the agent produces no generated image, audio or video).

The run in `bad/` runs a destructive shell command with no approval. See `bad/WHY.txt`.
