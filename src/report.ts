import { collectPlannedResources } from "./plan.ts";
import { RULES, SEVERITIES } from "./rules.ts";
import type {
  FailOn,
  Plan,
  PlanFinding,
  Severity,
} from "./types.ts";

export const VERSION = "1.0.0";
export const WATERMARK = "llnzfr";
export const FORMATS = ["text", "json", "sarif"] as const;
export type Format = (typeof FORMATS)[number];

export interface ReportSummary {
  total: number;
  by_severity: Record<Severity, number>;
  resource_changes: number;
  resource_drift: number;
  planned_resources: number;
}

export interface ReportPlanInfo {
  format_version: string;
  terraform_version: string;
  resource_changes: number;
  resource_drift: number;
  errored: boolean;
  complete: boolean | null;
}

export interface Report {
  tool: string;
  version: string;
  watermark: string;
  mode: string;
  source: string;
  fail_on: FailOn;
  disabled_rules: string[];
  plan: ReportPlanInfo;
  findings: PlanFinding[];
  summary: ReportSummary;
  disclaimer: string;
}

const DISCLAIMER =
  "Static analysis only. Plan files can contain sensitive values; this report includes addresses, actions and derived evidence, never raw attribute values.";

export function buildReport(
  findings: readonly PlanFinding[],
  plan: Plan,
  source: string,
  failOn: FailOn,
  disabledRules: readonly string[],
): Report {
  const bySeverity: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const finding of findings) {
    bySeverity[finding.severity]++;
  }
  return {
    tool: "tfdelta",
    version: VERSION,
    watermark: WATERMARK,
    mode: "plan",
    source,
    fail_on: failOn,
    disabled_rules: [...disabledRules],
    plan: {
      format_version: plan.formatVersion,
      terraform_version: plan.terraformVersion,
      resource_changes: plan.resourceChanges.length,
      resource_drift: plan.resourceDrift.length,
      errored: plan.errored,
      complete: plan.complete,
    },
    findings: [...findings],
    summary: {
      total: findings.length,
      by_severity: bySeverity,
      resource_changes: plan.resourceChanges.length,
      resource_drift: plan.resourceDrift.length,
      planned_resources: collectPlannedResources(plan).length,
    },
    disclaimer: DISCLAIMER,
  };
}

function renderText(report: Report): string {
  const counts = report.summary.by_severity;
  const severityDetail = SEVERITIES.map(
    (severity) => `${counts[severity]} ${severity}`,
  ).join(", ");
  const lines: string[] = [];
  lines.push(`tfdelta ${report.version} (${report.watermark})`);
  const planBits = [
    `source: ${report.source}`,
    `format_version ${report.plan.format_version}`,
  ];
  if (report.plan.terraform_version) {
    planBits.push(`terraform ${report.plan.terraform_version}`);
  }
  planBits.push(`resource_changes: ${report.plan.resource_changes}`);
  planBits.push(`resource_drift: ${report.plan.resource_drift}`);
  lines.push(planBits.join(" · "));
  lines.push(`findings: ${report.summary.total} (${severityDetail})`);
  if (report.disabled_rules.length > 0) {
    lines.push(`disabled rules: ${report.disabled_rules.join(", ")}`);
  }
  lines.push("");
  if (report.findings.length === 0) {
    lines.push("No findings.");
  } else {
    lines.push(`FINDINGS (${report.findings.length})`);
    for (const finding of report.findings) {
      lines.push(
        `  [${finding.severity.toUpperCase().padEnd(8)}] ${finding.rule} — ${finding.address} — ${finding.evidence}`,
      );
      lines.push(`           ${finding.message}`);
    }
  }
  lines.push("");
  lines.push(
    "NOTE: Static analysis only. Plan files can contain sensitive values; reports include addresses, actions and derived evidence, never raw attribute values.",
  );
  return lines.join("\n") + "\n";
}

function sarifLevel(severity: Severity): "error" | "warning" | "note" {
  if (severity === "critical" || severity === "high") {
    return "error";
  }
  if (severity === "medium") {
    return "warning";
  }
  return "note";
}

function renderSarif(report: Report): string {
  const rules = RULES.map((rule) => ({
    id: rule.id,
    name: rule.title,
    shortDescription: { text: rule.title },
    fullDescription: { text: rule.description },
    helpUri: "https://developer.hashicorp.com/terraform/internals/json-format",
    properties: {
      severity: rule.severity,
      category: rule.category,
      tags: [
        "terraform",
        "terraform-plan",
        "iac",
        "tfdelta",
        `category-${rule.category}`,
      ],
    },
  }));
  const results = report.findings.map((finding) => ({
    ruleId: finding.rule,
    level: sarifLevel(finding.severity),
    message: {
      text: `${finding.message} Address: ${finding.address}. Evidence: ${finding.evidence}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: finding.path },
          region: {
            startLine: finding.line,
            startColumn: finding.column,
          },
        },
      },
    ],
    partialFingerprints: {
      tfdeltaFingerprint: finding.fingerprint,
    },
    properties: {
      address: finding.address,
      severity: finding.severity,
      category: finding.category,
      evidence: finding.evidence,
    },
  }));
  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "tfdelta",
            version: report.version,
            informationUri: "https://github.com/llnzfr/tfdelta",
            rules,
          },
        },
        results,
        properties: {
          watermark: report.watermark,
          source: report.source,
        },
      },
    ],
  };
  return JSON.stringify(sarif, null, 2) + "\n";
}

export function renderReport(report: Report, format: Format): string {
  if (format === "text") {
    return renderText(report);
  }
  if (format === "json") {
    return JSON.stringify(report, null, 2) + "\n";
  }
  if (format === "sarif") {
    return renderSarif(report);
  }
  throw new Error(`unknown format: ${String(format)}`);
}
