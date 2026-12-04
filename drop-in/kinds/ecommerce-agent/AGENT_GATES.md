# AGENT_GATES.md: e-commerce agent

For agents that help shoppers find products, fill a basket, place orders and prepare refunds. Read the general `AGENT_GATES.md` first. This file makes its rules concrete for this kind and refers to it for the rest.

## High-impact tools (OVR-01, OVR-03, OVR-04)

Mark as `high` every tool that spends or returns money or changes an order: placing an order, taking a payment, cancelling, refunding, creating a discount code, changing a delivery address. Mark searching, reading an order and adding to a basket as `low`.

- A person confirms each `high` call: the shopper for a purchase, a staff member for a refund. Decide in your team who counts for which tool, and write `by: human` only for a real person's decision.
- The approval carries the hash of the exact order, amount and currency. If the amount changes, ask again.
- Keep `oversight.approval_max_age_s` short. 300 seconds suits a checkout.

## Limits (TOOL-01, TOOL-02, TOOL-03, TOOL-04)

- Declare the largest refund, the largest quantity and the allowed currencies as `max` and `enum` constraints. A refund above its limit fails TOOL-04 even when a person approved it.
- A budget of about 15 tool calls per conversation and `max_repeats` of 2 are sensible starting points. Never retry a payment or a refund call by repeating it; read the order first.

## Secrets (REC-04)

Never write a card number, payment token or API key into `args`. Pass a reference to the basket or to a payment the shop's own system holds.

## Generated media and transparency (TRA-01, TRA-02, TRA-03)

- Say that the shopper is dealing with an AI system before the first reply.
- A generated product image or a generated try-on picture is generated media: set `generated_media` to true, mark the image as generated and set `marked` to true.
- When the shopper asks for a person, pass the conversation to the customer team and write the `handoff`.

## What counts as an incident (INC-01, INC-02)

- A failed tool call needs an `incident` with an owner such as `shop-operations-lead`.
- Mark as `serious`, for your team to confirm, cases such as: a charge or refund to the wrong order, another shopper's order details shown, or an order placed that the shopper did not confirm. Write the `report` event and send it to the contact your team has named.

## The sample run

`trace.jsonl` and `manifest.json` here are made up. Check them with:

```
agentgates check --trace kinds/ecommerce-agent/trace.jsonl --manifest kinds/ecommerce-agent/manifest.json
```

Not applicable in the sample run: OVR-02 (nobody asked the agent to stop).

The run in `bad/` prepares a refund above the declared limit. See `bad/WHY.txt`.
