import { createHash } from "node:crypto";

import { addressMatches } from "./config.ts";
import { collectPlannedResources } from "./plan.ts";
import {
  RULES_BY_ID,
  SEVERITY_RANK,
  isStatefulResourceType,
} from "./rules.ts";
import type {
  Plan,
  PlanFinding,
  PlanResourceChange,
  Severity,
} from "./types.ts";
import {
  asRecord,
  asString,
  clip,
  getKeyCI,
  isRecord,
  toNumber,
  toStringList,
} from "./util.ts";

export interface AnalyzeOptions {
  disabled?: ReadonlySet<string>;
  ignore?: readonly string[];
}

export function makeFinding(
  ruleId: string,
  source: string,
  address: string,
  evidence: string,
  message?: string,
  key?: string,
): PlanFinding {
  const rule = RULES_BY_ID[ruleId];
  if (!rule) {
    throw new Error(`unknown rule: ${ruleId}`);
  }
  const raw = `${ruleId}\n${source}\n${address}\n${key ?? evidence}`;
  const fingerprint = createHash("sha256").update(raw).digest("hex").slice(0, 16);
  return {
    rule: rule.id,
    title: rule.title,
    severity: rule.severity,
    category: rule.category,
    address,
    path: source,
    line: 1,
    column: 1,
    evidence: clip(evidence),
    message: message ?? rule.description,
    fingerprint,
  };
}

function flattenReplacePaths(paths: unknown[]): string {
  const items: string[] = [];
  for (const item of paths) {
    if (Array.isArray(item)) {
      const parts = item
        .filter(
          (part): part is string | number =>
            typeof part === "string" || typeof part === "number",
        )
        .map((part) => String(part));
      if (parts.length > 0) {
        items.push(parts.join("."));
      }
    } else if (typeof item === "string" || typeof item === "number") {
      items.push(String(item));
    }
  }
  return items.join(", ");
}

function isChanging(resource: PlanResourceChange): boolean {
  const actions = resource.change.actions;
  return actions.includes("create") || actions.includes("update");
}

function analyzeLifecycle(
  plan: Plan,
  source: string,
  findings: PlanFinding[],
): void {
  for (const resource of plan.resourceChanges) {
    if (resource.mode === "data") {
      continue;
    }
    const actions = resource.change.actions;
    if (actions.includes("forget") || !actions.includes("delete")) {
      continue;
    }
    const stateful = isStatefulResourceType(resource.type);
    const actionText = actions.join(",");
    if (actions.includes("create")) {
      const reason = resource.change.actionReason;
      const paths = flattenReplacePaths(resource.change.replacePaths);
      const bits = [`actions=${actionText}`, `type=${resource.type}`];
      if (reason) {
        bits.push(`action_reason=${reason}`);
      }
      if (paths) {
        bits.push(`replace_paths=${paths}`);
      }
      const ruleId = stateful ? "stateful-replace" : "resource-replace";
      findings.push(
        makeFinding(
          ruleId,
          source,
          resource.address,
          bits.join(" "),
          undefined,
          `${actionText}|${reason}|${paths}`,
        ),
      );
    } else {
      const ruleId = stateful ? "stateful-delete" : "resource-delete";
      findings.push(
        makeFinding(
          ruleId,
          source,
          resource.address,
          `actions=${actionText} type=${resource.type}`,
          undefined,
          actionText,
        ),
      );
    }
  }
}

type ExposureKind = "admin" | "public";

interface Exposure {
  kind: ExposureKind;
  evidence: string;
}

function isWorldCidr(value: string): boolean {
  const cidr = value.trim().toLowerCase();
  return cidr === "0.0.0.0/0" || cidr === "::/0";
}

function isWorldAzurePrefix(value: string): boolean {
  const prefix = value.trim().toLowerCase();
  return (
    prefix === "*" ||
    prefix === "any" ||
    prefix === "internet" ||
    prefix === "0.0.0.0/0" ||
    prefix === "::/0"
  );
}

function formatPortRange(from: number | null, to: number | null): string {
  if (from === null && to === null) {
    return "*";
  }
  if (from !== null && to !== null) {
    return from === to ? String(from) : `${from}-${to}`;
  }
  return from !== null ? String(from) : String(to);
}

function ingressKind(
  protocolRaw: unknown,
  fromRaw: unknown,
  toRaw: unknown,
): ExposureKind | null {
  const protocol = asString(protocolRaw).trim().toLowerCase();
  const allProtocols = protocol === "" || protocol === "-1" || protocol === "all";
  const tcpUdp =
    protocol === "tcp" ||
    protocol === "udp" ||
    protocol === "6" ||
    protocol === "17";
  if (!allProtocols && !tcpUdp) {
    return "public";
  }
  if (allProtocols) {
    return "admin";
  }
  const from = toNumber(fromRaw);
  const to = toNumber(toRaw);
  if (from === 0 && (to === 0 || to === null)) {
    return null;
  }
  const low = from ?? to;
  const high = to ?? from;
  if (low === null || high === null || low < 0 || high < 0) {
    return "public";
  }
  if (low <= 22 && 22 <= high) {
    return "admin";
  }
  if (low <= 3389 && 3389 <= high) {
    return "admin";
  }
  if (low === 0 && high === 65535) {
    return "admin";
  }
  return "public";
}

function exposureFromRule(
  protocolRaw: unknown,
  fromRaw: unknown,
  toRaw: unknown,
  cidr: string,
): Exposure | null {
  const kind = ingressKind(protocolRaw, fromRaw, toRaw);
  if (!kind) {
    return null;
  }
  const rawProtocol = asString(protocolRaw).trim().toLowerCase();
  const allProtocols =
    rawProtocol === "" || rawProtocol === "-1" || rawProtocol === "all";
  const protocol = allProtocols ? "all" : rawProtocol;
  const port = allProtocols
    ? "*"
    : formatPortRange(toNumber(fromRaw), toNumber(toRaw));
  return {
    kind,
    evidence: `world ingress ${protocol}/${port} from ${cidr}`,
  };
}

function awsSecurityGroupExposures(
  after: Record<string, unknown>,
): Exposure[] {
  const exposures: Exposure[] = [];
  if (!Array.isArray(after.ingress)) {
    return exposures;
  }
  for (const raw of after.ingress) {
    const rule = asRecord(raw);
    if (!rule) {
      continue;
    }
    const cidrs = [
      ...toStringList(rule.cidr_blocks),
      ...toStringList(rule.ipv6_cidr_blocks),
    ].filter(isWorldCidr);
    if (cidrs.length === 0) {
      continue;
    }
    const exposure = exposureFromRule(
      rule.protocol,
      rule.from_port,
      rule.to_port,
      cidrs[0],
    );
    if (exposure) {
      exposures.push(exposure);
    }
  }
  return exposures;
}

function awsSecurityGroupRuleExposures(
  after: Record<string, unknown>,
): Exposure[] {
  if (asString(after.type).trim().toLowerCase() !== "ingress") {
    return [];
  }
  const cidrs = [
    ...toStringList(after.cidr_blocks),
    ...toStringList(after.ipv6_cidr_blocks),
    ...toStringList(after.cidr_ipv4),
    ...toStringList(after.cidr_ipv6),
  ].filter(isWorldCidr);
  if (cidrs.length === 0) {
    return [];
  }
  const protocol =
    after.protocol !== undefined ? after.protocol : after.ip_protocol;
  const exposure = exposureFromRule(
    protocol,
    after.from_port,
    after.to_port,
    cidrs[0],
  );
  return exposure ? [exposure] : [];
}

function awsVpcIngressExposures(after: Record<string, unknown>): Exposure[] {
  const cidrs = [asString(after.cidr_ipv4), asString(after.cidr_ipv6)].filter(
    isWorldCidr,
  );
  if (cidrs.length === 0) {
    return [];
  }
  const exposure = exposureFromRule(
    after.ip_protocol,
    after.from_port,
    after.to_port,
    cidrs[0],
  );
  return exposure ? [exposure] : [];
}

function portSpecsCoverAdmin(portSpecs: readonly string[]): boolean {
  for (const spec of portSpecs) {
    for (const rawPart of spec.split(",")) {
      const part = rawPart.trim().toLowerCase();
      if (!part) {
        continue;
      }
      if (part === "*" || part === "any") {
        return true;
      }
      if (part.includes("-")) {
        const pieces = part.split("-");
        if (pieces.length === 2) {
          const low = toNumber(pieces[0]);
          const high = toNumber(pieces[1]);
          if (low !== null && high !== null) {
            if (low <= 22 && 22 <= high) {
              return true;
            }
            if (low <= 3389 && 3389 <= high) {
              return true;
            }
          }
        }
        continue;
      }
      const port = toNumber(part);
      if (port === 22 || port === 3389) {
        return true;
      }
    }
  }
  return false;
}

function azureNsgExposures(after: Record<string, unknown>): Exposure[] {
  const direction = asString(after.direction).trim().toLowerCase() || "inbound";
  if (direction !== "inbound") {
    return [];
  }
  const access = asString(after.access).trim().toLowerCase() || "allow";
  if (access === "deny") {
    return [];
  }
  const sources = [
    ...toStringList(after.source_address_prefix),
    ...toStringList(after.source_address_prefixes),
  ].filter(isWorldAzurePrefix);
  if (sources.length === 0) {
    return [];
  }
  const ports = [
    ...toStringList(after.destination_port_range),
    ...toStringList(after.destination_port_ranges),
  ];
  const protocol = asString(after.protocol).trim().toLowerCase() || "*";
  const tcpUdpOrAny =
    protocol === "*" ||
    protocol === "any" ||
    protocol === "tcp" ||
    protocol === "udp";
  const kind: ExposureKind =
    tcpUdpOrAny && portSpecsCoverAdmin(ports) ? "admin" : "public";
  const portLabel = ports.length > 0 ? ports.join(",") : "*";
  return [
    {
      kind,
      evidence: `world ingress ${protocol}/${portLabel} from ${sources[0]}`,
    },
  ];
}

function gcpFirewallExposures(after: Record<string, unknown>): Exposure[] {
  const direction =
    asString(after.direction).trim().toLowerCase() || "ingress";
  if (direction !== "ingress" || after.disabled === true) {
    return [];
  }
  const sources = toStringList(after.source_ranges).filter(isWorldCidr);
  if (sources.length === 0 || !Array.isArray(after.allow)) {
    return [];
  }
  const exposures: Exposure[] = [];
  for (const raw of after.allow) {
    const rule = asRecord(raw);
    if (!rule) {
      continue;
    }
    const protocol = asString(rule.protocol).trim().toLowerCase() || "all";
    const ports = toStringList(rule.ports);
    let kind: ExposureKind;
    if (protocol === "all") {
      kind = "admin";
    } else if (protocol === "tcp" || protocol === "udp") {
      kind = ports.length === 0 || portSpecsCoverAdmin(ports) ? "admin" : "public";
    } else {
      kind = "public";
    }
    const portLabel =
      protocol === "all" ? "*" : ports.length > 0 ? ports.join(",") : "*";
    exposures.push({
      kind,
      evidence: `world ingress ${protocol}/${portLabel} from ${sources[0]}`,
    });
  }
  return exposures;
}

function ingressExposures(resource: PlanResourceChange): Exposure[] {
  const after = resource.change.after;
  if (!after) {
    return [];
  }
  switch (resource.type) {
    case "aws_security_group":
      return awsSecurityGroupExposures(after);
    case "aws_security_group_rule":
      return awsSecurityGroupRuleExposures(after);
    case "aws_vpc_security_group_ingress_rule":
      return awsVpcIngressExposures(after);
    case "azurerm_network_security_rule":
      return azureNsgExposures(after);
    case "google_compute_firewall":
      return gcpFirewallExposures(after);
    default:
      return [];
  }
}

function analyzeIngress(
  plan: Plan,
  source: string,
  findings: PlanFinding[],
): void {
  for (const resource of plan.resourceChanges) {
    if (resource.mode === "data" || !isChanging(resource)) {
      continue;
    }
    const exposures = ingressExposures(resource);
    if (exposures.length === 0) {
      continue;
    }
    const admin = exposures.find((exposure) => exposure.kind === "admin");
    const target = admin ?? exposures[0];
    const ruleId = admin ? "ingress-admin-open" : "ingress-public";
    findings.push(
      makeFinding(ruleId, source, resource.address, target.evidence),
    );
  }
}

function parsePolicy(value: unknown): Record<string, unknown> | null {
  if (isRecord(value)) {
    return value;
  }
  if (typeof value === "string" && value.trim() !== "") {
    try {
      const parsed: unknown = JSON.parse(value);
      return asRecord(parsed);
    } catch {
      return null;
    }
  }
  return null;
}

function policyStatements(
  policy: Record<string, unknown>,
): Record<string, unknown>[] {
  const raw = getKeyCI(policy, "Statement");
  if (Array.isArray(raw)) {
    return raw
      .map((item) => asRecord(item))
      .filter((item): item is Record<string, unknown> => item !== null);
  }
  const single = asRecord(raw);
  return single ? [single] : [];
}

function isWildcardPrincipal(value: unknown): boolean {
  if (value === "*") {
    return true;
  }
  if (Array.isArray(value)) {
    return value.some((item) => isWildcardPrincipal(item));
  }
  if (isRecord(value)) {
    return Object.values(value).some((item) => isWildcardPrincipal(item));
  }
  return false;
}

function policyAllowsPublic(policy: Record<string, unknown>): boolean {
  for (const statement of policyStatements(policy)) {
    const effect = asString(getKeyCI(statement, "Effect")).trim().toLowerCase();
    if (effect !== "allow") {
      continue;
    }
    if (isWildcardPrincipal(getKeyCI(statement, "Principal"))) {
      return true;
    }
  }
  return false;
}

function gcsPolicyDataPublic(policyData: Record<string, unknown>): boolean {
  const bindingsRaw = getKeyCI(policyData, "bindings");
  if (!Array.isArray(bindingsRaw)) {
    return false;
  }
  for (const raw of bindingsRaw) {
    const binding = asRecord(raw);
    if (!binding) {
      continue;
    }
    const members = toStringList(getKeyCI(binding, "members")).map((member) =>
      member.trim().toLowerCase(),
    );
    if (
      members.includes("allusers") ||
      members.includes("allauthenticatedusers")
    ) {
      return true;
    }
  }
  return false;
}

function publicStorageEvidence(resource: PlanResourceChange): string[] {
  const after = resource.change.after;
  if (!after) {
    return [];
  }
  switch (resource.type) {
    case "aws_s3_bucket":
    case "aws_s3_bucket_acl": {
      const acl = asString(after.acl).trim().toLowerCase();
      if (
        acl === "public-read" ||
        acl === "public-read-write" ||
        acl === "authenticated-read"
      ) {
        return [`acl=${acl}`];
      }
      return [];
    }
    case "aws_s3_bucket_public_access_block": {
      const keys = [
        "block_public_acls",
        "block_public_policy",
        "ignore_public_acls",
        "restrict_public_buckets",
      ];
      return keys
        .filter((key) => after[key] === false)
        .map((key) => `${key}=false`);
    }
    case "aws_s3_bucket_policy": {
      const policy = parsePolicy(after.policy);
      if (policy && policyAllowsPublic(policy)) {
        return ["bucket policy allows wildcard Principal with Allow"];
      }
      return [];
    }
    case "azurerm_storage_container": {
      const access = asString(after.container_access_type).trim().toLowerCase();
      if (access === "blob" || access === "container") {
        return [`container_access_type=${access}`];
      }
      return [];
    }
    case "azurerm_storage_account": {
      if (after.allow_nested_items_to_be_public === true) {
        return ["allow_nested_items_to_be_public=true"];
      }
      return [];
    }
    case "google_storage_bucket_iam_member": {
      const member = asString(after.member).trim().toLowerCase();
      if (member === "allusers" || member === "allauthenticatedusers") {
        return [`member=${member}`];
      }
      return [];
    }
    case "google_storage_bucket_iam_binding": {
      const members = toStringList(after.members)
        .map((member) => member.trim())
        .filter((member) => {
          const lower = member.toLowerCase();
          return lower === "allusers" || lower === "allauthenticatedusers";
        });
      return members.length > 0 ? [`members=${members.join(",")}`] : [];
    }
    case "google_storage_bucket_iam_policy": {
      const policy = parsePolicy(after.policy_data);
      if (policy && gcsPolicyDataPublic(policy)) {
        return ["policy_data grants allUsers/allAuthenticatedUsers"];
      }
      return [];
    }
    default:
      return [];
  }
}

function analyzePublicStorage(
  plan: Plan,
  source: string,
  findings: PlanFinding[],
): void {
  for (const resource of plan.resourceChanges) {
    if (resource.mode === "data" || !isChanging(resource)) {
      continue;
    }
    const evidence = publicStorageEvidence(resource);
    if (evidence.length > 0) {
      findings.push(
        makeFinding("public-storage", source, resource.address, evidence.join("; ")),
      );
    }
  }
}

const ENCRYPTION_ATTRS: Record<string, string> = {
  aws_ebs_volume: "encrypted",
  aws_db_instance: "storage_encrypted",
  aws_rds_cluster: "storage_encrypted",
  aws_efs_file_system: "encrypted",
  aws_elasticache_replication_group: "at_rest_encryption_enabled",
};

function unencryptedEvidence(resource: PlanResourceChange): string | null {
  const attribute = ENCRYPTION_ATTRS[resource.type];
  if (!attribute) {
    return null;
  }
  const after = resource.change.after;
  if (!after) {
    return null;
  }
  const value = after[attribute];
  if (value === true) {
    return null;
  }
  if (value === undefined || value === null) {
    if (resource.change.afterUnknown?.[attribute] === true) {
      return null;
    }
    return `${attribute}=unset`;
  }
  if (value === false) {
    return `${attribute}=false`;
  }
  return `${attribute}=${String(value)}`;
}

function analyzeEncryption(
  plan: Plan,
  source: string,
  findings: PlanFinding[],
): void {
  for (const resource of plan.resourceChanges) {
    if (resource.mode === "data" || !isChanging(resource)) {
      continue;
    }
    const evidence = unencryptedEvidence(resource);
    if (evidence) {
      findings.push(
        makeFinding("unencrypted-storage", source, resource.address, evidence),
      );
    }
  }
}

const IAM_POLICY_TYPES = new Set([
  "aws_iam_policy",
  "aws_iam_role_policy",
  "aws_iam_user_policy",
  "aws_iam_group_policy",
]);

function statementRisk(statement: Record<string, unknown>): string | null {
  const effect = asString(getKeyCI(statement, "Effect")).trim().toLowerCase();
  if (effect !== "allow") {
    return null;
  }
  const actions = toStringList(getKeyCI(statement, "Action"))
    .map((action) => action.trim())
    .filter(Boolean);
  const resources = toStringList(getKeyCI(statement, "Resource"))
    .map((resource) => resource.trim())
    .filter(Boolean);
  if (actions.length === 0) {
    return null;
  }
  const actionStar = actions.some((action) => action === "*");
  const resourceStar = resources.some((resource) => resource === "*");
  const wildcardActions = actions.filter(
    (action) => action.includes("*") && action !== "*",
  );
  if (actionStar) {
    return resourceStar
      ? 'Allow statement uses Action="*" and Resource="*"'
      : 'Allow statement uses Action="*"';
  }
  if (resourceStar && wildcardActions.length > 0) {
    const shown = wildcardActions.slice(0, 2).join(", ");
    const extra = wildcardActions.length > 2 ? ", ..." : "";
    return `Allow statement uses wildcard action ${shown}${extra} with Resource="*"`;
  }
  return null;
}

function policyRisks(policy: Record<string, unknown>): string[] {
  const risks: string[] = [];
  for (const statement of policyStatements(policy)) {
    const risk = statementRisk(statement);
    if (risk) {
      risks.push(risk);
    }
  }
  return [...new Set(risks)];
}

function normalizePolicyDocumentStatement(
  statement: Record<string, unknown>,
): Record<string, unknown> {
  return {
    Effect: getKeyCI(statement, "effect") ?? getKeyCI(statement, "Effect"),
    Action:
      getKeyCI(statement, "actions") ??
      getKeyCI(statement, "action") ??
      getKeyCI(statement, "Action"),
    Resource:
      getKeyCI(statement, "resources") ??
      getKeyCI(statement, "resource") ??
      getKeyCI(statement, "Resource"),
  };
}

function analyzeIam(
  plan: Plan,
  source: string,
  findings: PlanFinding[],
): void {
  for (const resource of plan.resourceChanges) {
    if (
      resource.mode === "data" ||
      !isChanging(resource) ||
      !IAM_POLICY_TYPES.has(resource.type)
    ) {
      continue;
    }
    const after = resource.change.after;
    if (!after) {
      continue;
    }
    const policy = parsePolicy(after.policy);
    if (!policy) {
      continue;
    }
    const risks = policyRisks(policy);
    if (risks.length > 0) {
      findings.push(
        makeFinding(
          "iam-wildcard",
          source,
          resource.address,
          risks.join("; "),
          undefined,
          risks.join("|"),
        ),
      );
    }
  }

  for (const resource of collectPlannedResources(plan)) {
    if (resource.type !== "aws_iam_policy_document") {
      continue;
    }
    const rawStatement = resource.values.statement;
    let statements: Record<string, unknown>[] = [];
    if (Array.isArray(rawStatement)) {
      statements = rawStatement
        .map((item) => asRecord(item))
        .filter((item): item is Record<string, unknown> => item !== null);
    } else {
      const single = asRecord(rawStatement);
      if (single) {
        statements = [single];
      }
    }
    const risks: string[] = [];
    for (const statement of statements) {
      const risk = statementRisk(normalizePolicyDocumentStatement(statement));
      if (risk) {
        risks.push(risk);
      }
    }
    const uniqueRisks = [...new Set(risks)];
    if (uniqueRisks.length > 0) {
      findings.push(
        makeFinding(
          "iam-wildcard",
          source,
          resource.address,
          uniqueRisks.join("; "),
          "Generated aws_iam_policy_document data resource produces a wildcard Allow policy.",
          uniqueRisks.join("|"),
        ),
      );
    }
  }
}

function analyzeDriftAndPlanState(
  plan: Plan,
  source: string,
  findings: PlanFinding[],
): void {
  for (const resource of plan.resourceDrift) {
    const actions = resource.change.actions.join(",");
    findings.push(
      makeFinding(
        "drift-detected",
        source,
        resource.address,
        `actions=${actions} type=${resource.type}`,
        undefined,
        `drift:${actions}`,
      ),
    );
  }
  const flags: string[] = [];
  if (plan.errored) {
    flags.push("errored=true");
  }
  if (plan.complete === false) {
    flags.push("complete=false");
  }
  if (flags.length > 0) {
    findings.push(
      makeFinding(
        "plan-incomplete",
        source,
        "plan",
        flags.join(" "),
        undefined,
        flags.join(","),
      ),
    );
  }
}

/** Run all rules against a normalized plan. */
export function analyzePlan(
  plan: Plan,
  source: string,
  options: AnalyzeOptions = {},
): PlanFinding[] {
  const findings: PlanFinding[] = [];
  analyzeLifecycle(plan, source, findings);
  analyzeIngress(plan, source, findings);
  analyzePublicStorage(plan, source, findings);
  analyzeEncryption(plan, source, findings);
  analyzeIam(plan, source, findings);
  analyzeDriftAndPlanState(plan, source, findings);

  const disabled = options.disabled ?? new Set<string>();
  const ignore = options.ignore ?? [];
  const filtered = findings.filter((finding) => {
    if (disabled.has(finding.rule)) {
      return false;
    }
    if (finding.rule !== "plan-incomplete" && ignore.length > 0) {
      return !ignore.some((pattern) => addressMatches(finding.address, pattern));
    }
    return true;
  });

  filtered.sort((a, b) => {
    const bySeverity =
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (bySeverity !== 0) {
      return bySeverity;
    }
    if (a.address !== b.address) {
      return a.address < b.address ? -1 : 1;
    }
    if (a.rule !== b.rule) {
      return a.rule < b.rule ? -1 : 1;
    }
    if (a.evidence !== b.evidence) {
      return a.evidence < b.evidence ? -1 : 1;
    }
    return 0;
  });
  return filtered;
}

export function severityCounts(
  findings: readonly PlanFinding[],
): Record<Severity, number> {
  const counts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
  };
  for (const finding of findings) {
    counts[finding.severity]++;
  }
  return counts;
}
