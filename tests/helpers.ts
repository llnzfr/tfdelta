import { analyzePlan } from "../src/analyzer.ts";
import { normalizePlan } from "../src/plan.ts";
import type { Plan, PlanFinding } from "../src/types.ts";

export type Json = Record<string, unknown>;

export function rc(
  type: string,
  address: string,
  actions: string[],
  after: Json | null = null,
  extraChange: Json = {},
  extra: Json = {},
): Json {
  return {
    address,
    mode: "managed",
    type,
    name: address.split(".").pop() ?? "resource",
    change: {
      actions,
      before: null,
      after,
      after_unknown: {},
      replace_paths: [],
      ...extraChange,
    },
    ...extra,
  };
}

export function planObject(changes: Json[] = [], extra: Json = {}): Json {
  return { format_version: "1.0", resource_changes: changes, ...extra };
}

export function normalize(changes: Json[] = [], extra: Json = {}): Plan {
  return normalizePlan(planObject(changes, extra));
}

export function analyze(
  changes: Json[],
  extra: Json = {},
  options: { disabled?: ReadonlySet<string>; ignore?: readonly string[] } = {},
): PlanFinding[] {
  return analyzePlan(normalize(changes, extra), "plan.json", options);
}

export function withRule(
  findings: readonly PlanFinding[],
  rule: string,
): PlanFinding[] {
  return findings.filter((finding) => finding.rule === rule);
}

export function countRule(
  findings: readonly PlanFinding[],
  rule: string,
): number {
  return withRule(findings, rule).length;
}
