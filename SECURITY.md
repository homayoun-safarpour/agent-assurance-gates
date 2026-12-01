# Security policy

## Report a problem privately

Please do not open a public issue for a security problem. Use GitHub's private vulnerability reporting instead: open the Security tab of this repository and choose "Report a vulnerability".

Say what you found, how to reproduce it, and which version you used. We will answer there.

## What counts

- A way to make `agentgates check` run code from a trace or a manifest.
- A way to make a gate pass when its check should fail, through a flaw in the check itself.
- A secret or personal detail committed to the repository.

## What does not count

A gate that cannot see something that was never written to the run record. Each gate states its limits. Please raise those as a normal issue.

## Threat model

Treat every `trace.jsonl` and `manifest.json` as written by an attacker. The tool only reads these files. It never runs them, never runs code from them and never contacts a network.

What the tool defends against:

- Output injection. Text from evidence is cleaned before it is printed or written to a page. Every character in the Unicode categories Cc, Cf, Cs, Co, Cn, Zl and Zp (control, format, surrogate, private use, unassigned, line and paragraph separators) is shown as a visible escape with a backslash, and so is every space character other than U+0020. Bidi marks, zero-width characters, tag characters and lone surrogates are all in those categories. Each echoed value is cut to 80 characters, and a double colon cannot start a workflow command. Every output line begins with fixed text of ours.
- Large or deep input. Size, line, event, nesting and findings limits are set, and an input over a limit fails the gates with a finding that names the limit. See `docs/EVIDENCE.md`.
- Slow patterns. REC-04 scans at most 100,000 characters of one value, and the patterns used on evidence text are linear.
- Bad paths. `--trace` and `--manifest` must be regular files, and the site builder refuses to write outside its folder.
- Pages. Every page carries a strict content security policy and a no-referrer policy, and has no inline style or script.
- The GitHub Action. Inputs are passed through environment variables, the gate list is checked against a fixed pattern, and every third-party action is pinned by full commit.

What the tool does not defend against:

- A record that was forged, edited or is incomplete. A pass means the record met the check, nothing more.
- Anything that was never written to the record.
- A secret in a record that is not in the tool call arguments, or in a value that is hidden in the middle of a very long argument.

## Supported versions

Only the latest release.
