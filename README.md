# tfdelta

![CI](https://github.com/llnzfr/tfdelta/actions/workflows/ci.yml/badge.svg)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Node.js >= 22.18](https://img.shields.io/badge/node-%3E%3D22.18-3c873a.svg)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178c6.svg)
![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-a78bfa.svg)
![Runtime dependencies: 0](https://img.shields.io/badge/runtime_deps-0-success.svg)

![tfdelta banner](assets/banner.svg)

**Read the plan, not the secrets.** `tfdelta` is an offline reviewer for the JSON plan that `terraform show -json` writes. It flags destructive and stateful changes, risky network ingress, public or unencrypted storage, wildcard IAM policies, drift and incomplete plans. Evidence is derived facts only, never raw plan values.

- 11 rules, zero runtime dependencies, Node.js >= 22.18 (native TypeScript, no build step).
- Text, JSON and SARIF 2.1.0 reports with stable 16-hex SHA-256 fingerprints.
- Strict validation of the plan JSON: `format_version` major 1 (`1.x` accepted, other majors rejected).
- `.tfdelta.json` config, address globs, CLI thresholds and GitHub Action.
- Written in TypeScript. Complement to full IaC scanners, not a replacement.

## Research notes (2026-12-30)

- **Terraform JSON output format** — [developer.hashicorp.com/terraform/internals/json-format](https://developer.hashicorp.com/terraform/internals/json-format). The docs state `format_version` is `"1.0"` since Terraform 1.1.0. A minor version increment marks backward-compatible changes and consumers should ignore unknown properties; a major increment marks incompatible changes and consumers should reject unsupported majors. The format describes `planned_values`, `resource_changes`, `resource_drift`, `output_changes` and `checks`, with `before`/`after`/`after_unknown` values, `replace_paths` and `action_reason` (for example `replace_because_tainted`). `resource_drift` has the same structure as `resource_changes`.
- **`terraform show -json PLANFILE`** — [developer.hashicorp.com/terraform/cli/commands/show](https://developer.hashicorp.com/terraform/cli/commands/show). This command produces the machine-readable JSON representation of a state or plan file, which is the only input `tfdelta` reads.
- **Existing IaC scanners** — [Checkov](https://github.com/bridgecrewio/checkov) scans Terraform configuration as well as Terraform plan and Terraform JSON outputs, alongside many other frameworks and policy/secret checks. The [tfsec repository](https://github.com/aquasecurity/tfsec) carries a "tfsec to Trivy Migration" notice and points scanning efforts to [Trivy](https://github.com/aquasecurity/trivy), which scans targets with a set of scanners. These tools are broader and heavier; `tfdelta` is a small, offline, single-purpose reviewer that consumes one plan JSON file and emits redacted findings.

These notes come from primary documentation and repositories fetched on 2026-12-30. `tfdelta` is not an official HashiCorp, Checkov, tfsec or Trivy project and does not claim to find everything those tools find.

## Why

A plan review often happens in CI where a human will not read thousands of lines of JSON. `terraform show -json` exposes the exact actions Terraform is about to take, including destroy/replace on data stores, ingress rules and policy documents. `tfdelta` answers a narrow question: does this plan destroy state, expose a port, widen permissions or leave the plan incomplete? It prints facts derived from the plan (address, resource type, actions, replacement reason and path, CIDR/port, attribute names, wildcard action pattern) and deliberately omits raw attribute values and policy text.

Plan files may still contain sensitive values. Treat them as confidential, do not commit them, and review the report before sharing it.

## Requirements

- Node.js **22.18 or newer** (TypeScript type stripping). Tested locally on Node 26.15.1; CI runs Node 24.x and 26.x.
- No runtime dependencies. `typescript` and `@types/node` are dev dependencies for typecheck and tests.
- No Terraform binary is needed to scan an existing JSON plan.

## Quick start

```bash
git clone https://github.com/llnzfr/tfdelta.git
cd tfdelta
node bin/tfdelta.ts --version
```

Scan the bundled example:

```bash
node bin/tfdelta.ts scan examples/plan.json
# exit code 1: 10 findings (4 critical, 4 high, 1 medium, 1 low)
```

Typical pipeline:

```bash
terraform show -json tfplan > plan.json
node bin/tfdelta.ts scan plan.json --format sarif --out tfdelta.sarif --fail-on high
cat plan.json | node bin/tfdelta.ts scan - --format json --out tfdelta.json
```

Install locally as a command if wanted:

```bash
npm install -g .
tfdelta scan plan.json
```

## Rules (11)

| Rule | Severity | Category | What it flags |
| --- | --- | --- | --- |
| `stateful-delete` | critical | lifecycle | Destroy of a data store, bucket, disk, key, secret, log or backup resource |
| `stateful-replace` | high | lifecycle | Destroy and recreate of a stateful resource |
| `resource-delete` | medium | lifecycle | Destroy of another resource |
| `resource-replace` | medium | lifecycle | Destroy and recreate of another resource |
| `ingress-admin-open` | critical | network | World-open ingress to port 22/3389 or all ports/protocols |
| `ingress-public` | high | network | World-open ingress to another port |
| `public-storage` | high | storage | Public S3 ACL/policy/access block setting, public Azure container/account, or public GCS bucket IAM |
| `unencrypted-storage` | high | storage | AWS EBS, RDS, EFS or ElastiCache planned with encryption not set to true |
| `iam-wildcard` | critical | iam | Allow statement with Action `"*"`, or wildcard action plus Resource `"*"`; also generated `aws_iam_policy_document` data resources |
| `drift-detected` | low | drift | Resource reported in `resource_drift` |
| `plan-incomplete` | high | plan | `errored=true` or `complete=false` |

Lifecycle rules use `change.actions` after normalization (for example `["delete"]` is a destroy; `["delete", "create"]` or `["create", "delete"]` is a replace). Network and storage rules inspect the normalized `after` values of changing resources, plus Azure NSG rules and GCP firewall rules. `stateful-delete` and `stateful-replace` exclude policy, ACL and configuration child resources so a bucket ACL change does not look like bucket deletion.

Inspect rules at runtime:

```bash
node bin/tfdelta.ts rules
node bin/tfdelta.ts rules --json
```

## Evidence redaction

Findings contain only derived facts:

- Resource address, resource type, normalized action list and mode.
- Replacement `action_reason` and `replace_paths` when present.
- For ingress: protocol, port range, world-open flag, CIDR, admin port; never the whole rule object.
- For storage: attribute names and enum flags such as `public_acl=true` or `encrypt_at_rest=false`; never bucket names or values.
- For IAM: the wildcard action pattern (`*` or `iam:*`) and statement index; never the policy document body.

Canary values placed in the example plan (for example `canary-do-not-print`) do not appear in text, JSON or SARIF output; tests assert this. Values listed in `after` are not included in report messages, evidence or fingerprints. Fingerprints hash rule id, address, path and line only.

## Configuration

`tfdelta` loads `.tfdelta.json` from the plan file directory, or from the current directory for stdin. Use `--config FILE` to choose another file.

```json
{
  "ignore": ["aws_instance.legacy", "module.sandbox.*"],
  "disable_rules": ["drift-detected"],
  "fail_on": "high"
}
```

- `ignore`: list of address globs. `*` matches any characters, `?` matches one character, matching is anchored to the whole address.
- `disable_rules`: list of rule ids from the table above; unknown ids are a config error.
- `fail_on`: `critical`, `high`, `medium`, `low` or `none` (default `high`).
- Unknown keys and wrong types are rejected with exit code 2.

Create a starter config:

```bash
node bin/tfdelta.ts init --repo .
```

CLI `--exclude GLOB` adds to `ignore`; CLI `--fail-on` overrides config `fail_on`.

## CLI reference

```text
tfdelta scan PLAN.json|- [--format text|json|sarif] [--out FILE]
               [--fail-on critical|high|medium|low|none] [--config FILE]
               [--exclude ADDRESS_GLOB]
tfdelta rules [--json]
tfdelta init [--repo DIR] [--force]
tfdelta --version
```

| Exit code | Meaning |
| --- | --- |
| 0 | Scan finished and no finding reached the `fail_on` threshold, or a non-scan command succeeded |
| 1 | A finding reached the `fail_on` threshold |
| 2 | Usage error, unreadable/invalid config, missing file, invalid plan JSON or unsupported `format_version` major |

Formats:

- `text` — human summary and findings.
- `json` — report with `tool`, `version`, `watermark`, `source`, `fail_on`, `plan`, `disabled_rules`, `findings`, summary counts and disclaimer.
- `sarif` — SARIF 2.1.0 log with rule metadata, locations and `partialFingerprints.tfdeltaFingerprint`.

`--out` writes the report to a file (creates parent directories); otherwise it goes to stdout. Errors go to stderr as `tfdelta: error: ...`.

## GitHub Actions

Use the composite action after creating the plan JSON:

```yaml
name: Plan review
on: pull_request

jobs:
  review:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@v4
      - name: Write plan JSON
        run: |
          terraform init
          terraform plan -out=tfplan
          terraform show -json tfplan > tfplan.json
      - uses: llnzfr/tfdelta@v1
        with:
          plan: tfplan.json
          format: sarif
          output: tfdelta.sarif
          fail-on: high
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with:
          sarif_file: tfdelta.sarif
```

Inputs: `plan` (default `tfplan.json`), `format` (default `sarif`), `output` (default `tfdelta.sarif`), `fail-on` (default `high`), `exclude` (newline-separated globs). The action sets up Node.js 26 and runs the repository's TypeScript entrypoint directly.

## Example

`examples/plan.json` is a synthetic Terraform 1.9 plan with:

- An RDS instance destroyed, an S3 bucket replaced due to `replace_because_tainted`, and an EC2 instance neither of which is stateful.
- A security group opening 22 and 443 to `0.0.0.0/0`, and an `aws_iam_policy_document` allowing `s3:*` on `*`.
- An unencrypted EBS volume, an S3 bucket with public ACL, a resource drift entry and a canary secret string that must not leak.

Observed on 2026-12-30 with Node 26.15.1 and `npm test`:

- 56 tests passed, 0 failed; `tsc --noEmit` passed.
- Example scan: exit code 1, `total: 10`, 4 critical, 4 high, 1 medium, 1 low, 11 rules registered, no canary leak.

## Limitations

- Reads Terraform plan JSON (`terraform show -json`) only. It does not parse HCL, state files, Terraform Cloud APIs or third-party plan formats.
- Validation follows the documented format shape, not the full JSON Schema. Unknown properties are ignored for compatibility, as the format guidance allows for minor versions.
- Rule coverage is a small, auditable set for AWS, Azure and GCP resources. Resource-type lists and attribute names are heuristics and can miss provider-specific variants.
- `format_version` major versions other than 1 are rejected instead of guessed.
- No policy language, no auto-fix, no secret scanning, no network calls.
- Static analysis cannot prove runtime exposure or encryption state; use it as one signal in review.
- Not affiliated with HashiCorp, Bridgecrew/Checkov, Aqua Security (tfsec/Trivy) or GitHub.

## Development

```bash
npm ci
npm run typecheck
npm test
npm run scan:example
```

`npm test` runs `tsc --noEmit` and `node --test` (56 tests across `tests/*.test.ts`). There is no build step: `bin/tfdelta.ts` runs the TypeScript sources directly. Source layout: `src/plan.ts` (validation and normalization), `src/rules.ts` (catalog and stateful heuristics), `src/analyzer.ts` (rule evaluation and redaction), `src/config.ts`, `src/report.ts`, `src/cli.ts`.

## Roadmap

- [x] Plan JSON validation, 11 rules, redaction, fingerprints, config and CI thresholds
- [x] Text, JSON and SARIF output; stdin input; composite action
- [ ] More resource coverage and provider-specific encryption attributes
- [ ] More detailed replacement-path summaries for high-impact replacements
- [ ] Optional Markdown report for pull request comments

Roadmap items are ideas, not commitments or dates.

## Research sources

Accessed 2026-12-30:

1. HashiCorp Terraform, JSON Output Format: https://developer.hashicorp.com/terraform/internals/json-format
2. HashiCorp Terraform, `terraform show` command: https://developer.hashicorp.com/terraform/cli/commands/show
3. Checkov repository: https://github.com/bridgecrewio/checkov
4. tfsec repository (migration notice to Trivy): https://github.com/aquasecurity/tfsec
5. Trivy repository: https://github.com/aquasecurity/trivy

## Support us

- Website: https://7owy.fun
- Bitcoin (BTC): `bc1qnj5js9852vjmumhcdaha4mnhc7xts35s72cgwj`
- Ethereum (ETH): `0x4d294f2d6Aa0561c57BaBF7Bb232F51cC478Ccbe`
- Solana (SOL): `2td52UovFixDkG745QpEkVZaACpBnH1EdDWKej9oihLy`

## License

MIT © 2026 llnzfr. See [LICENSE](LICENSE). Built and maintained by `llnzfr`.
