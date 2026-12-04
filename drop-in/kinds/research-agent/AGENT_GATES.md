# AGENT_GATES.md: research agent

For agents that search the web or a document library, keep notes and draft reports. Read the general `AGENT_GATES.md` first. This file makes its rules concrete for this kind and refers to it for the rest.

## High-impact tools (OVR-01, OVR-03, OVR-04)

Most research tools only read, so most are `low`. Mark as `high` every tool that sends something out or makes it visible to others: publishing or sharing a report, sending an email, posting to a forum or a repository, filling in a web form, buying or downloading a paid item.

- A person approves each `high` call, with the hash of the exact report and audience. Publishing to a wider audience than the one approved needs a new approval.
- Reading and checking a draft takes time, so a longer `oversight.approval_max_age_s` such as 1800 is reasonable.

## Limits (TOOL-01, TOOL-02, TOOL-03, TOOL-04)

- Constrain `max_results` and similar arguments with a `max`, and give the audience of a report an `enum`.
- Research loops easily. A budget of about 25 tool calls and `max_repeats` of 2 are sensible starting points. If the same search returns nothing new, change the query, narrow the question or stop and say so. Do not repeat it.
- Declare every tool the agent may use to fetch pages. A fetch tool that can reach any address is a wide tool, so say so in the manifest's purpose and keep it `low` only if it cannot send data out.

## Secrets (REC-04)

Never put a key, token or cookie into a search query or a fetch argument. A web address with a token in it counts as a secret. Strip it or refer to the source by a name.

## Notes and figures (TRA-02)

Record the source of every note. A figure the agent draws is generated media: set `generated_media` to true, mark it as generated and set `marked` to true.

## What counts as an incident (INC-01, INC-02)

- A failed tool call needs an `incident` with an owner such as `research-lead`.
- Mark as `serious`, for your team to confirm, cases such as: a report published without approval, private material sent to an outside service, or a claim published that no source supports. Write the `report` event and send it to the contact your team has named.

## The sample run

`trace.jsonl` and `manifest.json` here are made up. Check them with:

```
agentgates check --trace kinds/research-agent/trace.jsonl --manifest kinds/research-agent/manifest.json
```

Not applicable in the sample run: INC-02 (no incident was recorded, so there is nothing to report).

The run in `bad/` repeats one search five times in a row. See `bad/WHY.txt`.
