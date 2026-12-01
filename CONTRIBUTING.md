# Contributing

The rule: no gate without a runnable check and a planted failure.

## Propose a gate

Open an issue first with the question the gate asks and why it matters. Then send a pull request with all of these:

1. A gate file in `gates/`, named by its id, for example `gates/OVR-05.json`. It must follow `schema/gate.schema.json`. Give a plain question, the reason it is asked, the evidence that passes, the limits of the check, and the sources. A source that is marked as checked must say what it was checked against, and when.
2. A check in `agentgates/checks.py`, added to `CHECKS` under the same id. It reads the trace and the manifest and returns findings with a line number where it can.
3. A bad example in `examples/bad/<ID>/` with `trace.jsonl`, `manifest.json` and a one-line `WHY.txt`. It must fail this gate and no other gate. `examples/good` must still pass.
4. Tests in `tests/`: the bad example fails the new gate only, the good example passes, and each edge case of the check has its own test.

## Before you send it

```
python -B -m agentgates build
python -B -m agentgates site
python -B -m agentgates validate
python -B -m pytest -q -p no:cacheprovider
python -B tools/privacy_scan.py
```

`build` and `site` rewrite `gates.json`, `llms.txt`, the package data and `site/out`. Commit those too. CI fails if they are out of date.

## Rules for text and examples

- Plain, short English. British spelling. No hype words, no emojis.
- All examples are made up. No real names, addresses, keys or paths.
- Do not claim a legal reading you have not checked against the official text. Say what the text says and how the gate relates to it.

## Changing a check

Change the check, change its tests, and say in the pull request which good and bad examples are affected.
