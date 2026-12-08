# PLAN — baysoz-iamreach

**Baysöz Labs** <baysozlabs@proton.me>

## Vision

A deterministic, offline oracle that turns "is this IAM tenant a privilege
escalation away from full compromise?" into a CI gate that engineers actually
keep enabled.

## Release 1.0.0 — shipped

- [x] Fail-closed parser for IAM policies and scan documents.
- [x] Wildcard and ARN matching with the common condition-operator family.
- [x] Deny-wins evaluator with groups, permission boundaries and SCPs.
- [x] 24-technique privilege-escalation catalogue with witnesses.
- [x] Full-admin detection and conditional-grant downgrade.
- [x] GitHub OIDC `sub`/`aud`, wildcard-principal, cross-account and
      resource-policy analysis.
- [x] Text, JSON and SARIF 2.1.0 reporters with `--fail-on` gating.
- [x] `scan`, `validate`, `explain`, `rules`, `--version`, `--help` CLI.
- [x] Test suite, Ruff and Semgrep gates wired into GitHub Actions.

## Release 1.1 — planned

- [ ] Ingest native AWS `iam get-account-authorization-details` exports behind
      `--from-aws-export` (still offline).
- [ ] Terraform/CloudFormation IAM resource extraction into the same IR.
- [ ] Additional confidence weighting for resource-scoped grants.

## Release 1.2 — planned

- [ ] SCP hierarchy model (currently a flat union).
- [ ] Azure RBAC and GCP IAM profiles sharing the same path engine.
- [ ] Baseline/waiver file with expiry for accepted findings.

## Engineering rules

- Standard library only at runtime; `pytest` for tests.
- Every catalogue rule must have a positive and a negative test.
- No feature merges without green `pytest`, `ruff --select E,F,W,S,B` and
  `semgrep --config p/default`.
- Output remains deterministic; no timestamps in reports.
