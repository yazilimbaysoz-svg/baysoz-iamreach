# baysoz-iamreach

**Offline AWS IAM effective-permissions and privilege-escalation-path oracle with deterministic text, JSON and SARIF 2.1.0 CI gates.**

Maintained by **Baysöz Labs** — [baysozlabs@proton.me](mailto:baysozlabs@proton.me) — https://github.com

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-iamreach/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-iamreach/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-blue)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)
[![Output: SARIF 2.1.0](https://img.shields.io/badge/output-SARIF%202.1.0-purple)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Maintainer: Baysöz Labs](https://img.shields.io/badge/maintainer-Bays%C3%B6z%20Labs-black)](mailto:baysozlabs@proton.me)

`baysoz-iamreach` answers a single question without ever calling AWS: **can this
principal escalate its own privileges?** It ingests a portable JSON description
of IAM users, roles, groups, permission boundaries, service control policies and
resource policies, computes effective permissions with a deny-wins model, then
runs a curated privilege-escalation rule catalogue and cloud trust analysis.
Findings are deterministic and gate CI through `--fail-on` and SARIF 2.1.0.

- Zero network calls, zero AWS credentials, zero heavy services, zero LLMs.
- Pure Python 3.13 standard library — no runtime dependencies.
- Byte-for-byte stable output (no timestamps), ideal for reproducible CI.
- 24 escalation techniques plus OIDC/confused-deputy trust analysis.

## Why this exists

Cloud red teams have excellent *interactive* IAM tooling (`cloudsplaining`,
`iam-vulnerable`, `pathfinding.cloud`) but almost nothing that is **offline,
deterministic and CI-gateable**. The gap shows up repeatedly in the ecosystem:
see `salesforce/cloudsplaining` issue *"Automated Logic Ingestion for IAM
Privilege Escalation via Pathfinding.cloud"* and the `attackmap-analyzer-terraform`
request to model *"PassRole chains, policy-version/attach abuse, wildcard trust,
GitHub OIDC `sub` wildcards"*. `docs/MARKET_RESEARCH.md` documents the analysis.

## Install

```bash
uv venv
uv pip install -e .
uv run iamreach --version
```

`baysoz-iamreach` v1.0.0 — Baysöz Labs <baysozlabs@proton.me>

## Usage

```bash
# Human-readable report; exit 1 when a high/critical finding is present
uv run iamreach scan tests/fixtures/escalation_chain.json

# Machine-readable JSON
uv run iamreach scan tests/fixtures/escalation_chain.json --format json

# SARIF 2.1.0 for code scanning (e.g. github/codeql-action/upload-sarif)
uv run iamreach scan tests/fixtures/escalation_chain.json --format sarif --output iamreach.sarif

# Validate a document without scanning
uv run iamreach validate tests/fixtures/trust_and_resource.json

# Inspect effective permissions for one identity
uv run iamreach explain tests/fixtures/escalation_chain.json --identity deploy-bot

# List the escalation catalogue
uv run iamreach rules
```

### Real CLI output

```text
$ uv run iamreach scan tests/fixtures/escalation_chain.json

baysoz-iamreach 1.0.0 — Baysöz Labs <baysozlabs@proton.me>
source: tests/fixtures/escalation_chain.json
identities: 1
findings: 1 (critical=1, high=0, medium=0, low=0, info=0)

[CRITICAL] IAMREACH-PRIV-014  PassRole plus Lambda executes code as a privileged role
  identity: deploy-bot
  message: deploy-bot can perform iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction
  evidence:
    - iam:PassRole <- identity:deploy-bot:policy0[0]:PassDeployRole
    - lambda:CreateFunction <- identity:deploy-bot:policy0[1]:CreateFn
    - lambda:InvokeFunction <- identity:deploy-bot:policy0[2]:InvokeFn
  witness:
    1. lambda:CreateFunction on deploy-bot with a privileged role ARN.
    2. lambda:InvokeFunction to execute code under the privileged role.
  mitigation: Constrain iam:PassRole with iam:PassedToService conditions and an allow-list.
```

## Document format

A scan document is a single JSON object. Every field is local data; nothing is
fetched from AWS.

```json
{
  "identities": [
    {
      "type": "user",
      "name": "deploy-bot",
      "account": "111111111111",
      "groups": ["ci"],
      "boundary": { "Statement": { "Effect": "Allow", "Action": "s3:*", "Resource": "*" } },
      "policies": [
        {
          "Version": "2012-10-17",
          "Statement": [
            { "Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::111111111111:role/deploy-exec" }
          ]
        }
      ]
    }
  ],
  "groups": [
    { "name": "ci", "account": "111111111111", "policies": [] }
  ],
  "scps": [],
  "resource_policies": [
    { "resource": "arn:aws:s3:::shared/*", "policy": { "Statement": { "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::shared/*" } } }
  ]
}
```

- `identities[].trust_policy` is analysed for wildcard principals, GitHub OIDC
  `sub`/`aud` weaknesses and cross-account confused-deputy trust.
- `identities[].boundary` and top-level `scps` constrain effective permissions.
- `--context KEY=VALUE` (repeatable) supplies request context so conditional
  grants resolve instead of being reported as `conditional`.

## Architecture

```
            ┌────────────┐   parse/validate   ┌───────────────┐
 JSON  ───▶ │  policy.py │ ─────────────────▶ │   model.py    │
 document   └────────────┘   frozen dataclasses└──────┬────────┘
                                                    │
             ┌──────────────────────────────────────┼───────────────────────┐
             ▼                    ▼                  ▼                       ▼
      ┌────────────┐      ┌──────────────┐   ┌──────────────┐        ┌────────────┐
      │matching.py │◀────▶│ evaluate.py  │──▶│ escalation.py│───────▶│  trust.py  │
      │wildcards & │      │deny-wins +   │   │ 24 techniques│        │ OIDC/trust │
      │conditions  │      │boundary/SCP  │   │ + witnesses  │        │ + resource │
      └────────────┘      └──────────────┘   └──────────────┘        └────────────┘
                                                    │                       │
                                                    ▼                       ▼
                                             ┌──────────────┐      ┌─────────────┐
                                             │ scanner.py   │─────▶│  report.py  │
                                             │ sort + gate  │      │ text/JSON/  │
                                             └──────────────┘      │ SARIF 2.1.0 │
                                                                   └─────────────┘
```

See `docs/ARCHITECTURE.md` for the evaluation semantics and threat model.

## Escalation catalogue (excerpt)

| Id | Technique | Severity |
| --- | --- | --- |
| IAMREACH-ADMIN-001 | Effective `Action:*` on `Resource:*` | critical |
| IAMREACH-PRIV-013 | `iam:UpdateAssumeRolePolicy` trust takeover | critical |
| IAMREACH-PRIV-014 | `iam:PassRole` + Lambda execution | critical |
| IAMREACH-PRIV-015 | `iam:PassRole` + EC2 `RunInstances` | critical |
| IAMREACH-PRIV-016 | `iam:PassRole` + CloudFormation stack | critical |
| IAMREACH-PRIV-001 | `iam:CreatePolicyVersion` admin version | high |
| IAMREACH-PRIV-003/004/005 | Attach admin policy to user/group/role | high |
| IAMREACH-TRUST-001 | Wildcard principal in trust policy | critical |
| IAMREACH-TRUST-002 | Overly broad OIDC `sub` condition | high |
| IAMREACH-RSPOL-001 | Wildcard principal in resource policy | high |

Run `iamreach rules` for the full, authoritative list.

## CI integration

```yaml
- name: IAM privilege-escalation gate
  run: uv run iamreach scan iam.json --format sarif --fail-on high --output iamreach.sarif

- name: Upload SARIF
  uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: iamreach.sarif
```

Exit codes: `0` clean (or below `--fail-on`), `1` findings at/above the
threshold, `2` malformed input or usage error.

## Security

This tool is offline by design and processes untrusted JSON with a strict,
fail-closed parser. See `SECURITY.md` for the threat model and the responsible
disclosure address (**baysozlabs@proton.me**).

## License

MIT © 2026 **Baysöz Labs** <baysozlabs@proton.me>. See `LICENSE`.
