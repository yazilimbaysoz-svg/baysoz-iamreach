# Architecture — baysoz-iamreach

**Baysöz Labs** <baysozlabs@proton.me>

## 1. Goals

- Deterministic, offline evaluation of AWS IAM policy material.
- Explainable privilege-escalation findings with bounded witnesses.
- Stable text, JSON and SARIF 2.1.0 output suitable for CI gating.
- Pure standard library; no runtime dependencies; no network; no LLMs.

## 2. Module map

| Module | Responsibility |
| --- | --- |
| `errors.py` | `IamReachError` / `InputError` / `PolicyError` hierarchy |
| `model.py` | Frozen dataclasses: `Statement`, `Policy`, `Identity`, `Group`, `ResourcePolicy`, `ScanInput`, `Finding`, `ScanResult` |
| `matching.py` | Wildcard globs, action/ARN matching, condition-operator evaluation |
| `policy.py` | Fail-closed parsers for policy documents and scan documents |
| `evaluate.py` | Deny-wins decision engine, boundary/SCP constraints, admin detection |
| `escalation.py` | Rule catalogue (24 techniques) and detection using `allows_any` |
| `trust.py` | Role trust, GitHub OIDC breadth, confused deputy, resource policies |
| `scanner.py` | Orchestration, deterministic sorting, `--fail-on` gate helper |
| `report.py` | Text, JSON and SARIF renderers |
| `cli.py` | `scan`, `validate`, `explain`, `rules`, `--version` |

## 3. Data flow

1. **Read** — `cli._read_input` loads JSON from a path or stdin.
2. **Parse** — `policy.parse_scan_input` validates shape and normalises into
   frozen dataclasses. Any malformed construct raises `InputError`/`PolicyError`
   (exit code 2). No partial documents are ever evaluated.
3. **Evaluate** — `scanner.run_scan` builds an `Evaluator`, runs
   `escalation.detect` and `trust.analyze`, then sorts findings by
   `(-severity_rank, rule_id, identity)`.
4. **Render** — `report.render(result, fmt)` dispatches to text/JSON/SARIF.
5. **Gate** — `scanner.threshold_failed(result, fail_on)` decides the exit code.

## 4. Evaluation semantics

The evaluator is intentionally explicit about what it models.

### 4.1 Decision skeleton

For a precise `(action, resource)` query:

1. **Explicit deny wins.** A matching `Deny` in identity policies, group
   policies, the permission boundary, any SCP, or a matching resource policy
   returns `DENY` with `reason = "explicit-deny"`.
2. **Identity allow.** A matching `Allow` in identity or group policies grants.
3. **Resource policy allow.** For a concrete resource, a matching resource-based
   `Allow` whose `Principal` matches the identity also grants (OR semantics;
   cross-account friendly).
4. **Permission boundary.** If present, the action must also be allowed by the
   boundary, otherwise `DENY` with `reason = "boundary"`.
5. **SCP.** If any SCPs are supplied, the action must be allowed by at least one
   SCP (flat union assumption), otherwise `DENY` with `reason = "scp"`.

If no grant exists, the result is `DENY` with `reason = "implicit-deny"`.

### 4.2 "Any resource" queries

Escalation rules need to know whether an identity can perform an action *on some
resource*, because the exact target (a role ARN, a function, a user) is often
attacker-chosen. `Evaluator.allows_any` therefore treats a statement as
applicable when it grants the action on **any** resource scope, while still
honouring blanket denies, boundaries and SCPs.

### 4.3 Conditions

`matching.check_conditions` implements:

- String: `StringEquals`, `StringEqualsIgnoreCase`, `StringLike` (plus `Not`).
- ARN: `ArnEquals`, `ArnLike` (plus `Not`).
- `Bool`, `Null`.
- Numeric and date comparisons (`NumericLessThan`, `DateGreaterThan`, ...).
- IP: `IpAddress`, `NotIpAddress` (CIDR aware).
- Set qualifiers `ForAllValues:` / `ForAnyValue:` and `IfExists` suffixes.

When no request context is supplied, a conditional grant is recorded as
**allowed but conditional** and its finding severity is downgraded one level.
Passing `--context KEY=VALUE` resolves conditions and restores true severity.

### 4.4 Full-admin detection

`Evaluator.has_full_admin` looks for an unconditional `Allow` of `Action:*` on
`Resource:*` that is not fully neutralised by a boundary or SCP.

## 5. Privilege-escalation catalogue

Each `Rule` lists the minimum set of actions that must all be effectively
granted. Rules are evaluated per identity via `allows_any`. A finding carries:

- `evidence` — the concrete statements (`action <- label`) that satisfied each
  required action,
- `witness` — a bounded, human-readable attack chain,
- `mitigation` — the remediation guidance surfaced in SARIF `fullDescription`.

Techniques are grounded in public research (Rhino Security Labs, DataDog
pathfinding.cloud) and cover policy-version/attach abuse, PassRole service
chains (Lambda, EC2, CloudFormation, Glue, ECS, CodeBuild, SageMaker,
DataPipeline), credential creation, trust takeover and SSM.

## 6. Trust analysis

`trust.py` inspects `trust_policy` and resource policies:

- wildcard `Principal: "*"`,
- `NotPrincipal` misuse,
- cross-account root trust without `sts:ExternalId` / `aws:PrincipalArn`,
- GitHub OIDC `sub` breadth (`*`, `repo:org/*`, ref-only wildcards),
- missing or wildcard OIDC `aud`,
- wildcard `Principal` in resource-based policies.

## 7. Determinism

- No `datetime.now`, no randomness, no environment inspection, no network.
- Findings are sorted with a total order before rendering.
- JSON uses `indent=2` and `ensure_ascii=False`; SARIF rule order follows the
  sorted findings.

## 8. Failure modes

| Condition | Behaviour |
| --- | --- |
| Invalid JSON | `InputError`, exit 2 |
| Wrong `Effect`, conflicting `Action`/`NotAction` | `PolicyError`, exit 2 |
| Unknown identity in `explain` | `InputError`, exit 2 |
| Missing input file | `OSError`, exit 2 |
| Findings at/above `--fail-on` | exit 1 |
| Clean / below threshold / `--fail-on none` | exit 0 |

## 9. Performance

Evaluation is linear in the number of statements per query. The catalogue has a
fixed cost of roughly `sum(len(rule.requires))` queries per identity, which is
tiny for realistic accounts. Glob compilation is memoised with `lru_cache`.
