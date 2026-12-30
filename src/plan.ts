import type {
  Plan,
  PlanChange,
  PlanResourceChange,
  PlannedModule,
  PlannedResource,
  PlannedValues,
} from "./types.ts";
import { asRecord, asString, isRecord } from "./util.ts";

export class PlanError extends Error {}

function normalizeChange(
  changeRaw: unknown,
  entry: Record<string, unknown>,
  label: string,
): PlanChange {
  if (!isRecord(changeRaw)) {
    throw new PlanError(`${label} is missing a change object`);
  }
  const actionsRaw = changeRaw.actions;
  if (
    !Array.isArray(actionsRaw) ||
    !actionsRaw.every((item) => typeof item === "string")
  ) {
    throw new PlanError(`${label}.change.actions must be an array of strings`);
  }
  const afterRaw = changeRaw.after;
  let after: Record<string, unknown> | null = null;
  if (afterRaw !== undefined && afterRaw !== null) {
    if (!isRecord(afterRaw)) {
      throw new PlanError(`${label}.change.after must be an object or null`);
    }
    after = afterRaw;
  }
  const afterUnknownRaw = changeRaw.after_unknown;
  let afterUnknown: Record<string, unknown> | null = null;
  if (afterUnknownRaw !== undefined && afterUnknownRaw !== null) {
    if (!isRecord(afterUnknownRaw)) {
      throw new PlanError(
        `${label}.change.after_unknown must be an object or null`,
      );
    }
    afterUnknown = afterUnknownRaw;
  }
  const replacePathsRaw = changeRaw.replace_paths;
  if (replacePathsRaw !== undefined && !Array.isArray(replacePathsRaw)) {
    throw new PlanError(`${label}.change.replace_paths must be an array`);
  }
  const reasonRaw =
    changeRaw.action_reason !== undefined
      ? changeRaw.action_reason
      : entry.action_reason;
  if (reasonRaw !== undefined && typeof reasonRaw !== "string") {
    throw new PlanError(`${label}.change.action_reason must be a string`);
  }
  return {
    actions: [...(actionsRaw as string[])],
    after,
    afterUnknown,
    replacePaths: Array.isArray(replacePathsRaw) ? replacePathsRaw : [],
    actionReason: typeof reasonRaw === "string" ? reasonRaw : "",
  };
}

function normalizeResourceChange(
  entry: unknown,
  label: string,
): PlanResourceChange {
  if (!isRecord(entry)) {
    throw new PlanError(`${label} must be an object`);
  }
  const address = entry.address;
  if (typeof address !== "string" || address.trim() === "") {
    throw new PlanError(`${label} is missing a string address`);
  }
  const type = entry.type;
  if (typeof type !== "string" || type.trim() === "") {
    throw new PlanError(`${label} is missing a string type`);
  }
  if (entry.mode !== undefined && typeof entry.mode !== "string") {
    throw new PlanError(`${label}.mode must be a string`);
  }
  if (entry.name !== undefined && typeof entry.name !== "string") {
    throw new PlanError(`${label}.name must be a string`);
  }
  return {
    address,
    type,
    name: typeof entry.name === "string" ? entry.name : "",
    mode: typeof entry.mode === "string" ? entry.mode : "managed",
    change: normalizeChange(entry.change, entry, label),
  };
}

function normalizeModule(value: unknown, label: string): PlannedModule {
  if (!isRecord(value)) {
    throw new PlanError(`${label} must be an object`);
  }
  const resourcesRaw = value.resources;
  if (resourcesRaw !== undefined && !Array.isArray(resourcesRaw)) {
    throw new PlanError(`${label}.resources must be an array`);
  }
  const resources: PlannedResource[] = [];
  for (let index = 0; index < (resourcesRaw ?? []).length; index++) {
    const item = (resourcesRaw as unknown[])[index];
    const itemLabel = `${label}.resources[${index}]`;
    if (!isRecord(item)) {
      throw new PlanError(`${itemLabel} must be an object`);
    }
    if (typeof item.address !== "string" || item.address.trim() === "") {
      throw new PlanError(`${itemLabel} is missing a string address`);
    }
    if (typeof item.type !== "string" || item.type.trim() === "") {
      throw new PlanError(`${itemLabel} is missing a string type`);
    }
    if (item.mode !== undefined && typeof item.mode !== "string") {
      throw new PlanError(`${itemLabel}.mode must be a string`);
    }
    if (item.values !== undefined && !isRecord(item.values)) {
      throw new PlanError(`${itemLabel}.values must be an object`);
    }
    resources.push({
      address: item.address,
      type: item.type,
      name: typeof item.name === "string" ? item.name : "",
      mode: typeof item.mode === "string" ? item.mode : "managed",
      values: isRecord(item.values) ? item.values : {},
    });
  }
  const childRaw = value.child_modules;
  if (childRaw !== undefined && !Array.isArray(childRaw)) {
    throw new PlanError(`${label}.child_modules must be an array`);
  }
  const childModules: PlannedModule[] = [];
  for (let index = 0; index < (childRaw ?? []).length; index++) {
    childModules.push(
      normalizeModule(
        (childRaw as unknown[])[index],
        `${label}.child_modules[${index}]`,
      ),
    );
  }
  return { resources, childModules };
}

function normalizePlannedValues(value: unknown): PlannedValues | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (!isRecord(value)) {
    throw new PlanError("planned_values must be an object");
  }
  if (value.root_module === undefined || value.root_module === null) {
    return { rootModule: null };
  }
  return {
    rootModule: normalizeModule(value.root_module, "planned_values.root_module"),
  };
}

/** Validate and normalize the output of `terraform show -json`. */
export function normalizePlan(raw: unknown): Plan {
  if (!isRecord(raw)) {
    throw new PlanError(
      "plan JSON must be an object produced by terraform show -json",
    );
  }
  const formatVersion = raw.format_version;
  if (
    typeof formatVersion !== "string" ||
    !/^\d+\.\d+(?:\.\d+)?$/.test(formatVersion)
  ) {
    throw new PlanError(
      "missing or invalid format_version: expected output of terraform show -json",
    );
  }
  const major = formatVersion.split(".")[0];
  if (major !== "1") {
    throw new PlanError(
      `unsupported format_version ${formatVersion}: supported major version is 1`,
    );
  }
  if (
    raw.terraform_version !== undefined &&
    typeof raw.terraform_version !== "string"
  ) {
    throw new PlanError("terraform_version must be a string");
  }
  if (raw.errored !== undefined && typeof raw.errored !== "boolean") {
    throw new PlanError("errored must be a boolean");
  }
  if (raw.complete !== undefined && typeof raw.complete !== "boolean") {
    throw new PlanError("complete must be a boolean");
  }
  const changesRaw = raw.resource_changes;
  if (changesRaw !== undefined && !Array.isArray(changesRaw)) {
    throw new PlanError("resource_changes must be an array");
  }
  const resourceChanges = (changesRaw ?? []).map((entry, index) =>
    normalizeResourceChange(entry, `resource_changes[${index}]`),
  );
  const driftRaw = raw.resource_drift;
  if (driftRaw !== undefined && !Array.isArray(driftRaw)) {
    throw new PlanError("resource_drift must be an array");
  }
  const resourceDrift = (driftRaw ?? []).map((entry, index) =>
    normalizeResourceChange(entry, `resource_drift[${index}]`),
  );
  const plannedValues = normalizePlannedValues(raw.planned_values);
  return {
    formatVersion,
    terraformVersion: asString(raw.terraform_version),
    resourceChanges,
    resourceDrift,
    plannedValues,
    errored: raw.errored === true,
    complete:
      raw.complete === true ? true : raw.complete === false ? false : null,
  };
}

/** Parse JSON text and validate it as a Terraform plan representation. */
export function parsePlanJson(text: string): Plan {
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new PlanError(`invalid JSON: ${reason}`);
  }
  return normalizePlan(parsed);
}

/** Flatten all resources from planned_values.root_module and child modules. */
export function collectPlannedResources(plan: Plan): PlannedResource[] {
  const result: PlannedResource[] = [];
  const visit = (module: PlannedModule): void => {
    result.push(...module.resources);
    for (const child of module.childModules) {
      visit(child);
    }
  };
  if (plan.plannedValues?.rootModule) {
    visit(plan.plannedValues.rootModule);
  }
  return result;
}

export function plannedResourceRecord(
  value: unknown,
): Record<string, unknown> | null {
  return asRecord(value);
}
