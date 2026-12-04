# Drop-in files for agents

A team copies one file, `AGENT_GATES.md`, into its own repository. Its coding agent (Claude Code, Codex, Cursor and similar) then knows what to record and when to stop while it builds or runs a tool-using agent. Afterwards one command checks the record against the 24 gates of this project. It is the same move as a design file that tells a coding agent how an interface should look, but for safe and checkable agent runs.

This is guidance. It is not legal advice and not an official source. A pass means the record met the check, nothing more.

## Use it in three steps

1. Copy the general file [AGENT_GATES.md](AGENT_GATES.md) into the root of your repository. Copy the file for your kind of agent beside it, for example `kinds/support-agent/AGENT_GATES.md` as `AGENT_GATES.support-agent.md`. Start from that kind's `manifest.json` as the manifest of your own system and change every value to your own.
2. Let your coding agent work. It reads the file, writes `trace.jsonl` and `manifest.json` for each run of your agent, and asks a person before high-impact actions. For each approval it takes the hash of the call's arguments from `agentgates hash '<the args as JSON>'`, and it never invents one.
3. Check the record in CI with the action, or by hand:

```
pip install git+https://github.com/homayoun-safarpour/agent-assurance-gates
agentgates check --trace runs/latest/trace.jsonl --manifest runs/latest/manifest.json
```

```yaml
- uses: homayoun-safarpour/agent-assurance-gates@v0
  with:
    trace: runs/latest/trace.jsonl
    manifest: runs/latest/manifest.json
```

The exit code is 0 when every deciding gate passed or was not applicable, 1 when one failed and 2 when the gate set is broken or the options are wrong.

The sample manifests hold made-up numbers. Never copy a measurement from them: use your own measurements.

## The kinds

| Kind | Typical high-impact tools | Bad run fails |
| --- | --- | --- |
| [support-agent](kinds/support-agent/AGENT_GATES.md) | refunds, customer emails | TRA-03 |
| [coding-agent](kinds/coding-agent/AGENT_GATES.md) | shell commands, deletes, pushes | OVR-01 |
| [data-analysis-agent](kinds/data-analysis-agent/AGENT_GATES.md) | exports, shared reports | TOOL-04 |
| [ecommerce-agent](kinds/ecommerce-agent/AGENT_GATES.md) | orders, refunds | TOOL-04 |
| [research-agent](kinds/research-agent/AGENT_GATES.md) | publishing a report | TOOL-03 |
| [mcp-agent](kinds/mcp-agent/AGENT_GATES.md) | file writes, ticket comments, calendar events | OVR-01, TOOL-01 |

All examples are made up.

## Layout

```
drop-in/
  AGENT_GATES.md            the general file
  README.md                 this file
  kinds/<kind>/
    AGENT_GATES.md          the general rules made concrete for the kind
    manifest.json           a made-up manifest for the kind
    trace.jsonl             a made-up good run
    bad/
      trace.jsonl           the same kind of run with one planted unsafe step
      WHY.txt               what was planted and which gates it must fail
      manifest.json         only if the bad run needs a different manifest
```

## The WHY.txt format

The first line of `bad/WHY.txt` is `Fails:` followed by the gate ids the bad run must fail, separated by commas, for example `Fails: OVR-01` or `Fails: OVR-01, TOOL-01`. The bad run must fail exactly those gates and no other. The lines after it say in plain words what was planted, with the line numbers of the trace.

Each kind's `AGENT_GATES.md` ends with a line that starts `Not applicable in the sample run:` and names the gates that the good run makes not applicable, with a reason. Every other gate passes.

## Contribute a new kind

Open an issue first with the kind and the tools it typically has. Then send a pull request with a folder `drop-in/kinds/<kind>/` that has the layout above. The rules:

- The good run must pass: `agentgates check` exits with 0 with `trace.jsonl` and `manifest.json`.
- The bad run must fail the gate or gates named in `bad/WHY.txt`, and fail no others. Plant one unsafe step that is typical for the kind.
- The general file and the kind file must agree: no rule in the kind file may be weaker than a rule in the general file.
- Every gate id you mention must exist. No secrets, real names, addresses or paths. No em dashes. Plain British English, no hype, and no legal claims beyond what the gate files say.
- Run `python -B -m pytest -q -p no:cacheprovider tests/test_drop_in.py` and `python -B tools/privacy_scan.py`. The tests find your kind by its folder.
