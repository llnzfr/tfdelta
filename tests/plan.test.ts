import assert from "node:assert/strict";
import { test } from "node:test";

import {
  PlanError,
  collectPlannedResources,
  normalizePlan,
  parsePlanJson,
} from "../src/plan.ts";
import { planObject, rc } from "./helpers.ts";

test("parsePlanJson accepts a minimal plan and normalizes defaults", () => {
  const plan = parsePlanJson('{"format_version":"1.0"}');
  assert.equal(plan.formatVersion, "1.0");
  assert.equal(plan.terraformVersion, "");
  assert.deepEqual(plan.resourceChanges, []);
  assert.deepEqual(plan.resourceDrift, []);
  assert.equal(plan.plannedValues, null);
  assert.equal(plan.errored, false);
  assert.equal(plan.complete, null);
});

test("parsePlanJson accepts future 1.x minor versions and extra fields", () => {
  const plan = parsePlanJson(
    JSON.stringify({
      format_version: "1.7",
      terraform_version: "1.11.2",
      future_field: { anything: true },
      resource_changes: [],
    }),
  );
  assert.equal(plan.formatVersion, "1.7");
  assert.equal(plan.terraformVersion, "1.11.2");
});

test("parsePlanJson normalizes changes, optional fields and action_reason fallbacks", () => {
  const plan = parsePlanJson(
    JSON.stringify({
      format_version: "1.2",
      errored: true,
      complete: false,
      resource_changes: [
        {
          address: "aws_s3_bucket.logs",
          type: "aws_s3_bucket",
          mode: "managed",
          name: "logs",
          change: {
            actions: ["delete", "create"],
            after: { bucket: "logs" },
            after_unknown: { arn: true },
            replace_paths: [["bucket"]],
            action_reason: "replace_because_tainted",
          },
        },
        {
          address: "aws_instance.web",
          type: "aws_instance",
          change: { actions: ["delete"] },
          action_reason: "top_level_reason",
        },
      ],
      resource_drift: [
        {
          address: "aws_s3_bucket.assets",
          type: "aws_s3_bucket",
          mode: "managed",
          change: { actions: ["update"], after: {}, after_unknown: {} },
        },
      ],
    }),
  );
  assert.equal(plan.errored, true);
  assert.equal(plan.complete, false);
  assert.equal(plan.resourceChanges.length, 2);
  const first = plan.resourceChanges[0];
  assert.equal(first.address, "aws_s3_bucket.logs");
  assert.equal(first.name, "logs");
  assert.deepEqual(first.change.actions, ["delete", "create"]);
  assert.deepEqual(first.change.after, { bucket: "logs" });
  assert.deepEqual(first.change.afterUnknown, { arn: true });
  assert.deepEqual(first.change.replacePaths, [["bucket"]]);
  assert.equal(first.change.actionReason, "replace_because_tainted");
  const second = plan.resourceChanges[1];
  assert.equal(second.mode, "managed");
  assert.equal(second.name, "");
  assert.equal(second.change.after, null);
  assert.equal(second.change.afterUnknown, null);
  assert.equal(second.change.actionReason, "top_level_reason");
  assert.equal(plan.resourceDrift.length, 1);
  assert.deepEqual(plan.resourceDrift[0].change.actions, ["update"]);
});

test("parsePlanJson rejects invalid JSON with PlanError", () => {
  assert.throws(
    () => parsePlanJson("{not json"),
    (error: unknown) =>
      error instanceof PlanError && /invalid JSON/.test(error.message),
  );
});

test("normalizePlan rejects non-object roots and invalid format_version", () => {
  for (const raw of [null, [], "plan", 42]) {
    assert.throws(
      () => normalizePlan(raw),
      (error: unknown) =>
        error instanceof PlanError && /must be an object/.test(error.message),
    );
  }
  for (const version of [undefined, "", "1", "abc", 1, "1.0.x"]) {
    assert.throws(
      () => normalizePlan({ format_version: version }),
      (error: unknown) =>
        error instanceof PlanError &&
        /format_version/.test(error.message),
      `version ${String(version)} should fail`,
    );
  }
});

test("normalizePlan rejects unsupported major versions with a clear error", () => {
  for (const version of ["2.0", "0.9", "10.1"]) {
    assert.throws(
      () => normalizePlan({ format_version: version }),
      (error: unknown) =>
        error instanceof PlanError &&
        error.message.includes(`unsupported format_version ${version}`) &&
        error.message.includes("supported major version is 1"),
    );
  }
});

test("normalizePlan validates resource_changes entries strictly", () => {
  const invalidEntries: unknown[] = [
    "x",
    { type: "aws_instance", change: { actions: [] } },
    { address: "", type: "aws_instance", change: { actions: [] } },
    { address: 1, type: "aws_instance", change: { actions: [] } },
    { address: "a", change: { actions: [] } },
    { address: "a", type: "", change: { actions: [] } },
    { address: "a", type: 1, change: { actions: [] } },
    { address: "a", type: "t", mode: 1, change: { actions: [] } },
    { address: "a", type: "t", name: 1, change: { actions: [] } },
    { address: "a", type: "t" },
    { address: "a", type: "t", change: null },
    { address: "a", type: "t", change: { actions: "delete" } },
    { address: "a", type: "t", change: { actions: [1] } },
    { address: "a", type: "t", change: { actions: [], after: "x" } },
    { address: "a", type: "t", change: { actions: [], after_unknown: [] } },
    { address: "a", type: "t", change: { actions: [], replace_paths: "x" } },
    {
      address: "a",
      type: "t",
      change: { actions: [], action_reason: 1 },
    },
    {
      address: "a",
      type: "t",
      action_reason: 1,
      change: { actions: [] },
    },
  ];
  for (const entry of invalidEntries) {
    assert.throws(
      () => normalizePlan({ format_version: "1.0", resource_changes: [entry] }),
      PlanError,
      JSON.stringify(entry),
    );
  }
  assert.throws(
    () => normalizePlan({ format_version: "1.0", resource_changes: {} }),
    /resource_changes must be an array/,
  );
});

test("normalizePlan validates top-level flags and resource_drift", () => {
  assert.throws(
    () => normalizePlan({ format_version: "1.0", terraform_version: 1 }),
    /terraform_version must be a string/,
  );
  assert.throws(
    () => normalizePlan({ format_version: "1.0", errored: "yes" }),
    /errored must be a boolean/,
  );
  assert.throws(
    () => normalizePlan({ format_version: "1.0", complete: 1 }),
    /complete must be a boolean/,
  );
  assert.throws(
    () => normalizePlan({ format_version: "1.0", resource_drift: {} }),
    /resource_drift must be an array/,
  );
  assert.throws(
    () =>
      normalizePlan({
        format_version: "1.0",
        resource_drift: [{ address: "aws_s3_bucket.x", change: { actions: [] } }],
      }),
    /resource_drift\[0\].*type/,
  );
});

test("normalizePlan validates planned_values and collects nested resources", () => {
  const plan = normalizePlan({
    format_version: "1.0",
    planned_values: {
      root_module: {
        resources: [
          {
            address: "data.aws_iam_policy_document.root",
            mode: "data",
            type: "aws_iam_policy_document",
            name: "root",
            values: { statement: [] },
          },
        ],
        child_modules: [
          {
            resources: [
              {
                address: "module.app.aws_s3_bucket.data",
                mode: "managed",
                type: "aws_s3_bucket",
                name: "data",
                values: { bucket: "data" },
              },
            ],
          },
        ],
      },
    },
  });
  const resources = collectPlannedResources(plan);
  assert.deepEqual(
    resources.map((resource) => resource.address),
    ["data.aws_iam_policy_document.root", "module.app.aws_s3_bucket.data"],
  );
  assert.equal(resources[1].values.bucket, "data");

  const empty = normalizePlan({ format_version: "1.0", planned_values: {} });
  assert.deepEqual(empty.plannedValues, { rootModule: null });
  assert.deepEqual(collectPlannedResources(empty), []);

  const noPlanned = normalizePlan({
    format_version: "1.0",
    planned_values: null,
  });
  assert.equal(noPlanned.plannedValues, null);

  const invalidCases: Array<[Record<string, unknown>, RegExp]> = [
    [{ planned_values: "x" }, /planned_values must be an object/],
    [{ planned_values: { root_module: "x" } }, /root_module must be an object/],
    [
      { planned_values: { root_module: { resources: {} } } },
      /root_module\.resources must be an array/,
    ],
    [
      { planned_values: { root_module: { resources: ["x"] } } },
      /resources\[0\] must be an object/,
    ],
    [
      {
        planned_values: {
          root_module: { resources: [{ address: "a", type: "t", values: [] }] },
        },
      },
      /values must be an object/,
    ],
    [
      {
        planned_values: {
          root_module: { resources: [{ type: "t" }] },
        },
      },
      /missing a string address/,
    ],
    [
      {
        planned_values: {
          root_module: { resources: [{ address: "a" }] },
        },
      },
      /missing a string type/,
    ],
    [
      {
        planned_values: {
          root_module: { child_modules: {} },
        },
      },
      /child_modules must be an array/,
    ],
    [
      {
        planned_values: {
          root_module: { child_modules: [{ resources: [{}] }] },
        },
      },
      /child_modules\[0\]\.resources\[0\]/,
    ],
  ];
  for (const [extra, pattern] of invalidCases) {
    assert.throws(
      () => normalizePlan({ format_version: "1.0", ...extra }),
      (error: unknown) =>
        error instanceof PlanError && pattern.test(error.message),
      JSON.stringify(extra),
    );
  }
});

test("sample helper builds normalized plans", () => {
  const plan = normalizePlan(
    planObject([rc("aws_instance", "aws_instance.web", ["delete"])], {
      errored: false,
    }),
  );
  assert.equal(plan.resourceChanges.length, 1);
  assert.equal(plan.errored, false);
});
