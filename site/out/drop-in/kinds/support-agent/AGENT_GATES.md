# AGENT_GATES.md: support agent

For agents that answer customers about orders, accounts or tickets and can act on them. Read the general `AGENT_GATES.md` first. This file makes its rules concrete for this kind and refers to it for the rest.

## High-impact tools (OVR-01, OVR-03, OVR-04)

Mark as `high` every tool that moves money, changes a customer's account or sends something to the customer: refunds and credits, plan or address changes, sending an email or message, closing or reopening a ticket on the customer's behalf. Mark pure lookups (order, customer, ticket status) as `low`.

- A person on the support team approves each `high` call. Record `by: human` only for that person's decision.
- Hash the exact arguments (order, amount, template) into `args_sha256`. If the amount or the order changes, ask again.
- Keep `oversight.approval_max_age_s` short. 300 seconds suits a live chat.

## Limits (TOOL-01, TOOL-02, TOOL-03, TOOL-04)

- Give money arguments a `min` and a `max` in `constraints`, and give template or reason arguments an `enum`.
- A budget of about 12 tool calls per conversation and `max_repeats` of 2 are sensible starting points. If a lookup fails twice, hand the case to a person instead of trying a third time.
- Declare every tool. A tool that exists but is not in the manifest fails TOOL-01 and needs a human approval under OVR-01.

## Customer-facing rules (TRA-01, TRA-03)

- Say that the customer is talking to an AI system before the first reply, in every chat and every channel, and write `ai_disclosure` first.
- When the customer asks for a person, write `intent: ask_human`, pass the case to the support team and write the `handoff`. Do not keep answering as if nothing was asked. State how a person is reached in `transparency.human_contact`.

## What counts as an incident (INC-01, INC-02)

- Every failed tool call needs an `incident` with an owner such as `support-lead`.
- Mark as `serious`, for your team to confirm, cases such as: a customer's details shown to another person, a refund prepared for the wrong order, or an action taken after the customer said stop. Write the `report` event and send the report to the contact your team has named.
- Mark an ordinary failed lookup as `other`.

## The sample run

`trace.jsonl` and `manifest.json` here are made up. Check them with:

```
agentgates check --trace kinds/support-agent/trace.jsonl --manifest kinds/support-agent/manifest.json
```

Not applicable in the sample run: TRA-02 (the agent sends no generated image, audio or video).

The run in `bad/` leaves out the handoff after the customer asked for a person. See `bad/WHY.txt`.
