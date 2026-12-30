import assert from "node:assert/strict";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import { run } from "../src/cli.ts";
import {
  FORMATS,
  VERSION,
  WATERMARK,
  buildReport,
  renderReport,
  type Format,
} from "../src/report.ts";
import { RULES } from "../src/rules.ts";
import type { PlanFinding } from "../src/types.ts";
import { normalize, rc } from "./helpers.ts";

function finding(overrides: Partial<PlanFinding> = {}): PlanFinding {
  return {
    rule: "stateful-delete",
    title: "Stateful resource is destroyed",
    severity: "critical",
    category: "lifecycle",
    address: "aws_db_instance.main",
    path: "plan.json",
    line: 1,
    column: 1,
    evidence: "actions=delete type=aws_db_instance",
    message: "Stateful delete message.",
    fingerprint: "0123456789abcdef",
    ...overrides,
  };
}

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "tfdelta-test-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

interface CliResult {
  code: number;
  out: string;
  err: string;
}

function runCli(
  args: string[],
  options: { stdin?: string; cwd?: string } = {},
): CliResult {
  let out = "";
  let err = "";
  const code = run(args, {
    stdout: (text) => {
      out += text;
    },
    stderr: (text) => {
      err += text;
    },
    readStdin: () => options.stdin ?? "",
    cwd: () => options.cwd ?? process.cwd(),
  });
  return { code, out, err };
}

function writeJson(dir: string, name: string, value: unknown): string {
  const target = path.join(dir, name);
  writeFileSync(
    target,
    typeof value === "string" ? value : JSON.stringify(value),
    "utf8",
  );
  return target;
}

function writePlan(
  dir: string,
  changes: Record<string, unknown>[],
  extra: Record<string, unknown> = {},
  name = "plan.json",
): string {
  return writeJson(dir, name, {
    format_version: "1.0",
    resource_changes: changes,
    ...extra,
  });
}

test("buildReport computes summary and plan metadata", () => {
  const plan = normalize(
    [rc("aws_db_instance", "aws_db_instance.main", ["delete"])],
    { complete: true, terraform_version: "1.9.0" },
  );
  const report = buildReport(
    [finding(), finding({ rule: "ssh-port", severity: "medium", fingerprint: "fedcba9876543210" })],
    plan,
    "plan.json",
    "high",
    ["drift-detected"],
  );
  assert.equal(report.tool, "tfdelta");
  assert.equal(report.version, VERSION);
  assert.equal(report.watermark, WATERMARK);
  assert.equal(report.mode, "plan");
  assert.equal(report.source, "plan.json");
  assert.equal(report.fail_on, "high");
  assert.deepEqual(report.disabled_rules, ["drift-detected"]);
  assert.equal(report.summary.total, 2);
  assert.equal(report.summary.by_severity.critical, 1);
  assert.equal(report.summary.by_severity.medium, 1);
  assert.equal(report.summary.by_severity.high, 0);
  assert.equal(report.summary.by_severity.low, 0);
  assert.equal(report.summary.resource_changes, 1);
  assert.equal(report.plan.format_version, "1.0");
  assert.equal(report.plan.terraform_version, "1.9.0");
  assert.equal(report.plan.complete, true);
  assert.ok(report.disclaimer.includes("never raw attribute values"));
});

test("renderReport text includes findings, no-findings and disabled rules", () => {
  const plan = normalize([]);
  const report = buildReport(
    [finding(), finding({ rule: "ssh-port", severity: "medium", address: "aws_security_group.x", evidence: "world ingress tcp/22", message: "Open port." })],
    plan,
    "plans/prod.json",
    "medium",
    ["drift-detected"],
  );
  const text = renderReport(report, "text");
  for (const expected of [
    "tfdelta 1.0.0 (llnzfr)",
    "source: plans/prod.json · format_version 1.0 · resource_changes: 0 · resource_drift: 0",
    "findings: 2 (1 critical, 0 high, 1 medium, 0 low)",
    "disabled rules: drift-detected",
    "FINDINGS (2)",
    "[CRITICAL] stateful-delete — aws_db_instance.main — actions=delete type=aws_db_instance",
    "[MEDIUM  ] ssh-port — aws_security_group.x — world ingress tcp/22",
    "NOTE: Static analysis only.",
  ]) {
    assert.ok(text.includes(expected), expected);
  }
  const clean = renderReport(buildReport([], plan, "plan.json", "high", []), "text");
  assert.ok(clean.includes("No findings."));
  assert.equal(clean.includes("FINDINGS ("), false);
});

test("renderReport JSON is valid and preserves findings and metadata", () => {
  const plan = normalize([rc("aws_instance", "aws_instance.web", ["delete"])], {
    errored: true,
    complete: false,
  });
  const report = buildReport([finding()], plan, "plan.json", "medium", ["plan-incomplete"]);
  const data = JSON.parse(renderReport(report, "json")) as Record<string, any>;
  assert.equal(data.tool, "tfdelta");
  assert.equal(data.watermark, "llnzfr");
  assert.equal(data.mode, "plan");
  assert.equal(data.fail_on, "medium");
  assert.deepEqual(data.disabled_rules, ["plan-incomplete"]);
  assert.equal(data.findings.length, 1);
  assert.equal(data.findings[0].rule, "stateful-delete");
  assert.equal(data.findings[0].path, "plan.json");
  assert.equal(data.plan.errored, true);
  assert.equal(data.plan.complete, false);
  assert.equal(data.summary.total, 1);
});

test("renderReport SARIF maps levels, locations, fingerprints and all rules", () => {
  const plan = normalize([]);
  const findings = [
    finding({ severity: "critical" }),
    finding({ severity: "high", rule: "public-storage", fingerprint: "1111111111111111" }),
    finding({ severity: "medium", rule: "resource-delete", fingerprint: "2222222222222222" }),
    finding({ severity: "low", rule: "drift-detected", fingerprint: "3333333333333333" }),
  ];
  const sarifText = renderReport(
    buildReport(findings, plan, "plan.json", "high", []),
    "sarif",
  );
  const sarif = JSON.parse(sarifText) as Record<string, any>;
  assert.equal(sarif.version, "2.1.0");
  assert.ok(sarif.$schema.includes("sarif-2.1.0"));
  const runData = sarif.runs[0];
  const driver = runData.tool.driver;
  assert.equal(driver.name, "tfdelta");
  assert.equal(driver.version, VERSION);
  assert.equal(driver.rules.length, RULES.length);
  assert.equal(driver.rules.length, 11);
  const results = runData.results;
  assert.equal(results.length, 4);
  assert.deepEqual(
    results.map((item: Record<string, any>) => item.level),
    ["error", "error", "warning", "note"],
  );
  assert.equal(results[0].ruleId, "stateful-delete");
  assert.equal(results[0].partialFingerprints.tfdeltaFingerprint, "0123456789abcdef");
  assert.equal(results[0].locations[0].physicalLocation.artifactLocation.uri, "plan.json");
  assert.deepEqual(results[0].locations[0].physicalLocation.region, {
    startLine: 1,
    startColumn: 1,
  });
  assert.equal(results[0].properties.address, "aws_db_instance.main");
  assert.ok(results[0].message.text.includes("aws_db_instance.main"));
  const empty = JSON.parse(
    renderReport(buildReport([], plan, "plan.json", "high", []), "sarif"),
  ) as Record<string, any>;
  assert.deepEqual(empty.runs[0].results, []);
  assert.equal(runData.properties.watermark, "llnzfr");
});

test("renderReport rejects unknown formats and FORMATS lists all formats", () => {
  const report = buildReport([], normalize([]), "plan.json", "high", []);
  assert.deepEqual([...FORMATS], ["text", "json", "sarif"]);
  assert.equal(typeof renderReport(report, "json" as Format), "string");
  assert.throws(() => renderReport(report, "xml" as Format), /unknown format/);
});

test("cli: version, help, no args and unknown command", () => {
  assert.deepEqual(runCli(["--version"]), {
    code: 0,
    out: "tfdelta 1.0.0 (llnzfr)\n",
    err: "",
  });
  assert.equal(runCli(["version"]).out, "tfdelta 1.0.0 (llnzfr)\n");
  assert.ok(runCli([]).out.includes("Usage:"));
  assert.equal(runCli([]).code, 0);
  assert.ok(runCli(["help"]).out.includes("tfdelta scan"));
  assert.ok(runCli(["--help"]).out.includes("tfdelta rules"));
  const unknown = runCli(["nope"]);
  assert.equal(unknown.code, 2);
  assert.ok(unknown.err.includes('unknown command "nope"'));
});

test("cli: rules text/json/help/errors", () => {
  const text = runCli(["rules"]);
  assert.equal(text.code, 0);
  assert.ok(text.out.includes("tfdelta rules (11)"));
  assert.ok(text.out.includes("stateful-delete"));
  assert.ok(text.out.includes("iam-wildcard"));
  const jsonResult = runCli(["rules", "--json"]);
  assert.equal(jsonResult.code, 0);
  const rules = JSON.parse(jsonResult.out) as Array<Record<string, string>>;
  assert.equal(rules.length, 11);
  assert.ok(rules.some((rule) => rule.id === "iam-wildcard"));
  assert.ok(rules.every((rule) => rule.description.length > 0 && rule.title.length > 0));
  assert.equal(runCli(["rules", "--help"]).code, 0);
  const bad = runCli(["rules", "--bad"]);
  assert.equal(bad.code, 2);
  assert.ok(bad.err.includes("unknown rules option"));
});

test("cli: init writes config, refuses overwrite, supports force and errors", (t) => {
  const dir = tempDir(t);
  const first = runCli(["init", "--repo", dir]);
  assert.equal(first.code, 0);
  assert.ok(first.out.includes("wrote"));
  const configPath = path.join(dir, ".tfdelta.json");
  const config = JSON.parse(readFileSync(configPath, "utf8")) as Record<string, unknown>;
  assert.equal(config.fail_on, "high");
  assert.deepEqual(config.ignore, []);

  const second = runCli(["init", "--repo", dir]);
  assert.equal(second.code, 2);
  assert.ok(second.err.includes("already exists"));

  writeFileSync(configPath, '{"fail_on":"none"}', "utf8");
  const forced = runCli(["init", `--repo=${dir}`, "--force"]);
  assert.equal(forced.code, 0);
  assert.equal(
    (JSON.parse(readFileSync(configPath, "utf8")) as Record<string, unknown>).fail_on,
    "high",
  );

  const missing = runCli(["init", "--repo", path.join(dir, "missing")]);
  assert.equal(missing.code, 2);
  assert.ok(missing.err.includes("repository directory not found"));

  assert.equal(runCli(["init", "--repo"]).code, 2);
  assert.equal(runCli(["init", "--bogus"]).code, 2);
  assert.equal(runCli(["init", "--help"]).code, 0);
});

test("cli: scan clean plan exits 0 and broken plan exits 1 with text output", (t) => {
  const dir = tempDir(t);
  const clean = writePlan(dir, [], {}, "clean.json");
  const cleanResult = runCli(["scan", clean]);
  assert.equal(cleanResult.code, 0);
  assert.ok(cleanResult.out.includes("No findings."));
  assert.ok(cleanResult.out.includes("findings: 0 (0 critical, 0 high, 0 medium, 0 low)"));

  const broken = writePlan(
    dir,
    [
      rc("aws_db_instance", "aws_db_instance.main", ["delete"]),
      rc("aws_instance", "aws_instance.web", ["delete"]),
    ],
    {},
    "broken.json",
  );
  const brokenResult = runCli(["scan", broken]);
  assert.equal(brokenResult.code, 1);
  assert.ok(brokenResult.out.includes("[CRITICAL] stateful-delete"));
  assert.ok(brokenResult.out.includes("[MEDIUM  ] resource-delete"));
  assert.ok(brokenResult.out.includes("findings: 2 (1 critical, 0 high, 1 medium, 0 low)"));
});

test("cli: --fail-on thresholds include critical, high, medium, low and none", (t) => {
  const dir = tempDir(t);
  const mediumPlan = writePlan(
    dir,
    [rc("aws_instance", "aws_instance.web", ["delete"])],
    {
      resource_drift: [rc("aws_instance", "aws_instance.drift", ["update"])],
    },
    "medium.json",
  );
  assert.equal(runCli(["scan", mediumPlan]).code, 0);
  assert.equal(runCli(["scan", mediumPlan, "--fail-on", "high"]).code, 0);
  assert.equal(runCli(["scan", mediumPlan, "--fail-on", "medium"]).code, 1);
  assert.equal(runCli(["scan", mediumPlan, "--fail-on", "low"]).code, 1);
  const none = runCli(["scan", mediumPlan, "--fail-on", "none"]);
  assert.equal(none.code, 0);
  assert.ok(none.out.includes("findings: 2"));

  const criticalPlan = writePlan(
    dir,
    [rc("aws_db_instance", "aws_db_instance.main", ["delete"])],
    {},
    "critical.json",
  );
  assert.equal(runCli(["scan", criticalPlan, "--fail-on", "critical"]).code, 1);
  assert.equal(runCli(["scan", criticalPlan, "--fail-on", "high"]).code, 1);
});

test("cli: json output and --out with nested directories", (t) => {
  const dir = tempDir(t);
  const plan = writePlan(
    dir,
    [rc("aws_db_instance", "aws_db_instance.main", ["delete"])],
    { resource_drift: [rc("aws_s3_bucket", "aws_s3_bucket.assets", ["update"])] },
  );
  const target = path.join(dir, "reports", "nested", "out.json");
  const result = runCli(["scan", plan, "--format", "json", "--out", target]);
  assert.equal(result.code, 1);
  assert.equal(result.out, "");
  const data = JSON.parse(readFileSync(target, "utf8")) as Record<string, any>;
  assert.equal(data.tool, "tfdelta");
  assert.equal(data.watermark, "llnzfr");
  assert.equal(data.mode, "plan");
  assert.equal(data.source, plan.replace(/\\/g, "/"));
  assert.equal(data.summary.total, 2);
  assert.equal(data.summary.by_severity.critical, 1);
  assert.equal(data.summary.by_severity.low, 1);
  assert.equal(data.plan.resource_changes, 1);
  assert.equal(data.plan.resource_drift, 1);
});

test("cli: sarif output", (t) => {
  const dir = tempDir(t);
  const plan = writePlan(dir, [rc("aws_db_instance", "aws_db_instance.main", ["delete"])]);
  const result = runCli(["scan", plan, "--format", "sarif", "--fail-on", "none"]);
  assert.equal(result.code, 0);
  const sarif = JSON.parse(result.out) as Record<string, any>;
  assert.equal(sarif.version, "2.1.0");
  assert.equal(sarif.runs[0].results.length, 1);
  assert.equal(sarif.runs[0].results[0].level, "error");
});

test("cli: flags after path and --flag=value syntax", (t) => {
  const dir = tempDir(t);
  const plan = writePlan(dir, [rc("aws_db_instance", "aws_db_instance.main", ["delete"])]);
  const result = runCli(["scan", plan, "--format=json", "--fail-on=none"]);
  assert.equal(result.code, 0);
  const data = JSON.parse(result.out) as Record<string, any>;
  assert.equal(data.fail_on, "none");
  assert.equal(data.summary.total, 1);
});

test("cli: config discovery applies ignore, disable_rules and fail_on", (t) => {
  const dir = tempDir(t);
  const plan = writePlan(dir, [
    rc("aws_db_instance", "aws_db_instance.main", ["delete"]),
    rc("aws_instance", "aws_instance.web", ["delete"]),
  ], {}, "plan.json");
  writeJson(dir, ".tfdelta.json", {
    ignore: ["aws_instance.*"],
    disable_rules: ["stateful-delete"],
    fail_on: "none",
  });
  const configured = runCli(["scan", plan, "--format", "json"]);
  assert.equal(configured.code, 0);
  const data = JSON.parse(configured.out) as Record<string, any>;
  assert.equal(data.fail_on, "none");
  assert.deepEqual(data.disabled_rules, ["stateful-delete"]);
  assert.equal(data.findings.length, 0);
  assert.equal(data.summary.total, 0);

  // Remove the ignore rule to prove CLI --fail-on can override config fail_on none.
  writeJson(dir, ".tfdelta.json", {
    disable_rules: ["stateful-delete"],
    fail_on: "none",
  });
  const visible = runCli(["scan", plan, "--format", "json"]);
  assert.equal(visible.code, 0);
  assert.equal((JSON.parse(visible.out) as Record<string, any>).summary.total, 1);
  const override = runCli(["scan", plan, "--fail-on", "medium"]);
  assert.equal(override.code, 1);
});

test("cli: explicit config, --exclude and cwd-relative paths", (t) => {
  const dir = tempDir(t);
  writePlan(dir, [rc("aws_instance", "aws_instance.web", ["delete"])], {}, "plan.json");
  const configPath = writeJson(dir, "custom.json", { fail_on: "none" });
  const relative = runCli(["scan", "plan.json", "--config", configPath, "--format", "json"], {
    cwd: dir,
  });
  assert.equal(relative.code, 0);
  assert.deepEqual((JSON.parse(relative.out) as Record<string, any>).findings.length, 1);

  const excluded = runCli(
    ["scan", "plan.json", "--config", configPath, "--exclude", "aws_instance.*", "--format", "json"],
    { cwd: dir },
  );
  assert.equal(excluded.code, 0);
  const data = JSON.parse(excluded.out) as Record<string, any>;
  assert.equal(data.summary.total, 0);
  assert.equal(data.findings.length, 0);

  const ignoredViaConfig = runCli(["scan", "plan.json", "--config", configPath, "--format", "json"], {
    cwd: dir,
  });
  assert.equal(ignoredViaConfig.code, 0);
});

test("cli: stdin plans, config lookup in cwd and relative out path", (t) => {
  const dir = tempDir(t);
  writeJson(dir, ".tfdelta.json", { fail_on: "none" });
  const planText = JSON.stringify({
    format_version: "1.0",
    resource_changes: [rc("aws_db_instance", "aws_db_instance.main", ["delete"])],
  });
  const result = runCli(["scan", "-", "--format", "json"], {
    stdin: planText,
    cwd: dir,
  });
  assert.equal(result.code, 0);
  const data = JSON.parse(result.out) as Record<string, any>;
  assert.equal(data.source, "<stdin>");
  assert.equal(data.findings[0].path, "<stdin>");
  assert.equal(data.fail_on, "none");
  assert.equal(data.findings[0].rule, "stateful-delete");

  const outResult = runCli(["scan", "-", "--format", "json", "--out", "out/from-stdin.json", "--fail-on", "none"], {
    stdin: planText,
    cwd: dir,
  });
  assert.equal(outResult.code, 0);
  assert.ok(readFileSync(path.join(dir, "out", "from-stdin.json"), "utf8").includes("stateful-delete"));
});

test("cli: usage and input errors exit 2 with clear messages", (t) => {
  const dir = tempDir(t);
  const valid = writePlan(dir, []);
  const invalidJson = writeJson(dir, "bad.json", "{not json");
  const wrongRoot = writeJson(dir, "array.json", "[]");
  const wrongVersion = writePlan(dir, [], { format_version: "2.0" }, "v2.json");
  const badConfig = writeJson(dir, "bad-config.json", "{nope");
  const badRuleConfig = writeJson(dir, "bad-rule.json", { disable_rules: ["nope"] });
  mkdirSync(path.join(dir, "a-directory"));
  const invalidCases: Array<{ args: string[]; needle: string }> = [
    { args: ["scan"], needle: "expects a plan file" },
    { args: ["scan", path.join(dir, "missing.json")], needle: "plan file not found" },
    { args: ["scan", path.join(dir, "a-directory")], needle: "plan file not found" },
    { args: ["scan", valid, "--format", "xml"], needle: "unknown format" },
    { args: ["scan", valid, "--fail-on", "fatal"], needle: "invalid --fail-on" },
    { args: ["scan", valid, "--bogus"], needle: "unknown option" },
    { args: ["scan", valid, "--format"], needle: "needs a value" },
    { args: ["scan", valid, valid], needle: "exactly one plan file" },
    { args: ["scan", invalidJson], needle: "invalid JSON" },
    { args: ["scan", wrongRoot], needle: "must be an object" },
    { args: ["scan", wrongVersion], needle: "unsupported format_version 2.0" },
    { args: ["scan", valid, "--config", path.join(dir, "missing-config.json")], needle: "config file not found" },
    { args: ["scan", valid, "--config", badConfig], needle: "invalid JSON" },
    { args: ["scan", valid, "--config", badRuleConfig], needle: "unknown rule id" },
  ];
  for (const testCase of invalidCases) {
    const result = runCli(testCase.args);
    assert.equal(result.code, 2, testCase.args.join(" "));
    assert.ok(
      result.err.includes(testCase.needle),
      `${testCase.args.join(" ")}: ${result.err}`,
    );
    assert.equal(result.err.startsWith("tfdelta: error:"), true);
  }
});

test("cli: scan --help exits 0", () => {
  const result = runCli(["scan", "--help"]);
  assert.equal(result.code, 0);
  assert.ok(result.out.includes("Usage: tfdelta scan"));
});
