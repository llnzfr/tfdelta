# Changelog

All notable changes to `tfdelta` are documented here. This project follows semantic versioning.

## [1.0.0] - 2026-12-30

### Added

- Offline reviewer for `terraform show -json` plan files, written in TypeScript for Node.js 22.18+ with zero runtime dependencies.
- Strict plan validation: JSON root, `format_version` major 1 (`1.x` accepted, other majors rejected), `resource_changes`, `resource_drift`, `planned_values`, `errored`, `complete`, `terraform_version`, `change.actions`, `after`, `after_unknown`, `replace_paths` and `action_reason` types.
- 11 rules:
  - Lifecycle: `stateful-delete`, `resource-delete`, `stateful-replace`, `resource-replace`.
  - Network: `ingress-admin-open`, `ingress-public` for AWS security groups and rules, Azure NSG rules and GCP firewall rules.
  - Storage: `public-storage` (S3 ACL/bucket policy/public access block, Azure container/account, GCS IAM) and `unencrypted-storage` (EBS, RDS instance/cluster, EFS, ElastiCache).
  - IAM: `iam-wildcard` for managed IAM policy resources and generated `aws_iam_policy_document` data resources in `planned_values`.
  - Drift and plan state: `drift-detected`, `plan-incomplete`.
- Redacted-by-design evidence: findings include addresses, resource types, actions, replacement reasons/paths, CIDR/port/protocol facts, encryption attributes, storage access enums and wildcard action patterns, but never raw attribute values or policy text.
- Stable 16-hex SHA-256 fingerprints, severity sorting, `.tfdelta.json` config (`ignore`, `disable_rules`, `fail_on`) and address globs.
- `scan` (file or `-` stdin), `rules` and `init` commands; text, JSON and SARIF 2.1.0 output; `--out`; exit codes 0 clean, 1 threshold reached, 2 usage/config/plan error.
- Composite GitHub Action, CI workflow (Linux Node 24.x/26.x, Windows Node 26.x), 10-finding synthetic plan example and README research notes with sources.

### Quality

- TypeScript strict typecheck (`tsc --noEmit`) and a `node:test` suite covering plan validation, config validation and globs, rules catalog, every rule (positive and negative cases), redaction canaries, deterministic ordering, reports/SARIF and CLI exit codes.
- Runtime dependencies: none. Dev dependencies: `typescript`, `@types/node`.
- MIT license.
