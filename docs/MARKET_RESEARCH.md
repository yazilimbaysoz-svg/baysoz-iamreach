# Market research — AWS IAM privilege-escalation tooling

**Baysöz Labs** <baysozlabs@proton.me> · appsec-redteam division · 2026-2027 horizon

## 1. Problem statement

Identity and Access Management is the control plane for every cloud resource.
In AWS, a single over-broad `iam:PassRole`, a forgotten non-default policy
version, or a `repo:org/*` OIDC subject condition is enough to convert a low
privilege workload into account administrator. This class of defect is:

- **Not a vulnerability in AWS** — it is a configuration property of the
  customer's policies, so scanners must reason about the customer's own data.
- **Combinatorial** — escalation is a *path* built from multiple individually
  benign permissions (`iam:PassRole` + `lambda:CreateFunction` +
  `lambda:InvokeFunction`).
- **Time-sensitive for CI** — teams want a deterministic, reviewable gate on
  every pull request that changes IAM, not a point-in-time console audit.

## 2. Ecosystem survey (live GitHub mining, 2026)

The following projects were inspected with `gh search repos` / `gh search issues`
and by reading their issue trackers. Star counts are approximate at time of
research and are included only for relative sizing.

| Project | Stars | What it does | Gap for CI |
| --- | --- | --- | --- |
| `salesforce/cloudsplaining` | ~2k | Scans IAM policies for excessive privilege | Python library + AWS-oriented; JSON/SARIF CI story is bolted on |
| `RhinoSecurityLabs/AWS-IAM-Privilege-Escalation` | ~937 | Canonical catalogue of privesc methods | Documentation, not an evaluator |
| `BishopFox/iam-vulnerable` | ~604 | Terraform playground of vulnerable IAM | Deliberately vulnerable lab, not a gate |
| `DataDog/pathfinding.cloud` | ~166 | AWS IAM privesc **path library** | Library/data, no offline evaluator or SARIF gate |
| `lightspin-tech/red-shadow` | ~94 | IAM privesc reconnaissance | Requires live AWS credentials / API access |
| `naorhaziz/ecscape` | ~53 | EC2/SSM escalation checks | Narrow scope, interactive |
| `andrewkrug/iam-recon` | ~5 | Attack-path mapper | Early stage |

### Live pain-point evidence

Two open issues make the gap explicit:

1. `salesforce/cloudsplaining` — **"Proposal: Implement Automated Logic Ingestion
   for IAM Privilege Escalation via Pathfinding.cloud"**. Practitioners want the
   pathfinding.cloud knowledge base (PassRole chains, policy-version abuse,
   wildcard trust) consumed by an evaluator, not read by hand.
2. `mlaify/attackmap-analyzer-terraform` — **"Model IAM privilege-escalation
   paths (PassRole chains, policy-version/attach abuse, wildcard trust, GitHub
   OIDC `sub` wildcards, IMDSv1) and emit first-class misconfig records"**. The
   requester enumerates exactly the rule families this project ships.

Additional signal from `gh search issues "iam privilege escalation"`:
repeated bug-bounty reports for `PassRole + EC2` and threat-detection projects
adding Sigma rules for `AdministratorAccess` attachment. The demand is broad and
current, not a single vendor's opinion.

## 3. Gap this project fills

No widely used tool combines **all** of the following:

1. **Offline** — no AWS credentials, no API enumeration, no network. Policies
   are supplied as a portable JSON document, so it works on air-gapped runners
   and in untrusted PRs.
2. **Deterministic** — identical input yields byte-identical output; no clock,
   no randomness, no LLM. Safe for reproducible CI and code review.
3. **Path-aware** — models escalation as multi-action chains with bounded
   witnesses, not a flat list of scary actions.
4. **Trust-aware** — analyses role trust policies, GitHub OIDC `sub`/`aud`
   breadth and cross-account confused-deputy patterns.
5. **CI-native** — emits **SARIF 2.1.0** and supports `--fail-on` severity gating
   with clean exit codes.

`baysoz-iamreach` is that tool. It is intentionally a *library + CLI* so teams
can embed the evaluator in policy-as-code pipelines.

## 4. Positioning within the Baysöz Labs portfolio

The Baysöz Labs appsec-redteam catalogue already covers Kubernetes RBAC
(`baysoz-rbacpaths`), Vault ACLs (`baysoz-vaultpaths`), Terraform plan blast
radius (`planradius`), gRPC auth (`baysoz-grpcauth`), OAuth/OIDC protocol
conformance (`baysoz-authcodegate`), SBOM/VEX (`baysoz-vexverdict`) and OIDC
trust-policy conformance for GitHub Actions (`baysoz-oidclattice`). None of these
evaluates **AWS IAM policy semantics and privilege-escalation paths**. This is a
distinct, adjacent slot: cloud identity authorization rather than CI workflow
identity or Kubernetes authorization.

## 5. Design consequences

- The rule catalogue is **data**, not prose: each rule lists the minimum action
  set, a severity, a witness template and a mitigation. This keeps findings
  explainable and auditable.
- Condition evaluation is first-class because OIDC breadth and confused-deputy
  guards (`sts:ExternalId`, `aws:PrincipalArn`) live entirely in `Condition`
  blocks.
- The input schema is deliberately **not** AWS's raw JSON export. It is a small,
  documented IR that captures exactly the facts needed for authorisation review,
  which keeps parsing fail-closed and testable.

## 6. Non-goals

- No live AWS enumeration, no credential handling, no exploitation.
- No attempt to model every AWS service-specific authorisation quirk; the
  evaluator targets the IAM policy decision skeleton (deny-wins, boundaries,
  SCPs, groups, resource policies) and documents its assumptions in
  `docs/ARCHITECTURE.md`.

## 7. Success criteria

- Zero false positives on the narrow-OIDC control fixture.
- Every catalogue technique has a positive and negative test.
- Clean run of `pytest`, `ruff --select E,F,W,S,B` and `semgrep p/default`.
- SARIF validates and gates real CI.
