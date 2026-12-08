# Security Policy — baysoz-iamreach

**Baysöz Labs** <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
| --- | --- |
| 1.x | Yes |

## Reporting a vulnerability

Email **baysozlabs@proton.me** with a description, a reproducer scan document
and the affected version. Do not open a public issue for an unfixed security
bug. We aim to acknowledge within 72 hours and to publish a coordinated fix and
advisory.

## Threat model

`baysoz-iamreach` consumes untrusted JSON. Its security posture is built around
that fact.

### In scope

- **Malicious scan documents** — deeply nested JSON, contradictory statements,
  unknown operators. The parser is fail-closed and rejects malformed input; it
  never `eval`s, executes or interpolates IAM strings.
- **ReDoS** — wildcard patterns are compiled to anchored regular expressions
  with only `.*` and `.` expansions; patterns come from the document and are
  matched against bounded action/ARN strings. Compilation is memoised.
- **Path handling** — input and `--output` paths are used with `pathlib` only;
  no shell is invoked.
- **Information disclosure** — reports contain only fields supplied in the
  document plus the tool version/vendor string. No environment variables, host
  names or credentials are read.

### Out of scope

- The correctness of the policies you feed in. The tool reports what the data
  says; garbage in, accurately-labelled garbage out.
- Exploiting AWS. This project never contacts AWS and provides no exploitation
  capability.
- Denial of service through extremely large documents beyond normal OS limits.

## Design principles

1. **No network.** The package imports no networking libraries and performs no
   DNS or HTTP.
2. **No execution.** No `subprocess`, no `eval`/`exec`, no `pickle`, no `yaml`.
3. **Fail closed.** Unknown structures raise and abort rather than being
   guessed at.
4. **Deterministic.** No clock, randomness or CWD dependence.
5. **Least surface.** Pure standard library; empty runtime dependency set.

## Supply chain

- Editable install via `uv`; build backend is `hatchling`.
- CI installs exact tooling (`pytest`, `ruff`, `semgrep`) at job time and runs
  both static analysis and security scanning on every push and pull request.
- `semgrep --config p/default --error` must report zero findings before release.
