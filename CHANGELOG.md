# Changelog — baysoz-iamreach

All notable changes to this project are documented here.
Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
This project adheres to [Semantic Versioning](https://semver.org/).

## [1.0.0] — 2026-12-08

### Added

- Offline parse and validation of IAM policy documents and scan documents
  (`identities`, `groups`, `permission boundaries`, `scps`, `resource_policies`).
- Deny-wins evaluation engine with group policies, permission boundaries,
  service control policies and resource-policy grants.
- Wildcard and ARN matching plus a broad condition-operator family
  (String/ARN/Bool/Null/Numeric/Date/IP, `ForAllValues`/`ForAnyValue`,
  `IfExists`).
- 24-technique privilege-escalation catalogue with bounded witnesses and
  mitigations, plus effective full-admin detection.
- Conditional-grant handling: unresolved conditions are reported as
  `conditional` and downgrade severity by one level; `--context` resolves them.
- Role trust analysis: wildcard principals, `NotPrincipal`, cross-account
  confused-deputy trust, GitHub OIDC `sub` breadth and `aud` weaknesses,
  wildcard resource-based policies.
- Deterministic text, JSON and SARIF 2.1.0 reporters.
- CLI: `scan`, `validate`, `explain`, `rules`, `--version`, `--help`, with
  `--format`, `--output`, `--fail-on` and repeatable `--context`.
- Test suite and CI gates (`pytest`, `ruff --select E,F,W,S,B`,
  `semgrep --config p/default`).

### Security

- Fully offline, fail-closed parser; no network, no code execution, no secrets.

[1.0.0]: https://github.com/yazilimbaysoz-svg/baysoz-iamreach/releases/tag/v1.0.0
