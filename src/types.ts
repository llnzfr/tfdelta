export type Severity = "critical" | "high" | "medium" | "low";
export type FailOn = Severity | "none";
export type RuleCategory = "lifecycle" | "network" | "storage" | "iam" | "drift" | "plan";

export interface PlanChange {
  actions: string[];
  after: Record<string, unknown> | null;
  afterUnknown: Record<string, unknown> | null;
  replacePaths: unknown[];
  actionReason: string;
}

export interface PlanResourceChange {
  address: string;
  type: string;
  name: string;
  mode: string;
  change: PlanChange;
}

export interface PlannedResource {
  address: string;
  type: string;
  name: string;
  mode: string;
  values: Record<string, unknown>;
}

export interface PlannedModule {
  resources: PlannedResource[];
  childModules: PlannedModule[];
}

export interface PlannedValues {
  rootModule: PlannedModule | null;
}

export interface Plan {
  formatVersion: string;
  terraformVersion: string;
  resourceChanges: PlanResourceChange[];
  resourceDrift: PlanResourceChange[];
  plannedValues: PlannedValues | null;
  errored: boolean;
  complete: boolean | null;
}

export interface Rule {
  id: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  description: string;
}

export interface PlanFinding {
  rule: string;
  title: string;
  severity: Severity;
  category: RuleCategory;
  address: string;
  path: string;
  line: number;
  column: number;
  evidence: string;
  message: string;
  fingerprint: string;
}
