import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { test } from "node:test";

import {
  CONFIG_NAME,
  ConfigError,
  addressMatches,
  defaultConfig,
  isIgnoredAddress,
  loadConfig,
  validateConfig,
} from "../src/config.ts";
import {
  FAIL_ON_VALUES,
  RULES,
  RULES_BY_ID,
  SEVERITIES,
  SEVERITY_RANK,
  failsThreshold,
  isStatefulResourceType,
} from "../src/rules.ts";
import type { Severity } from "../src/types.ts";

function tempDir(t: { after: (fn: () => void) => void }): string {
  const dir = mkdtempSync(path.join(os.tmpdir(), "tfdelta-config-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("defaultConfig returns the high threshold with empty lists", () => {
  assert.deepEqual(defaultConfig(), {
    ignore: [],
    disable_rules: [],
    fail_on: "high",
  });
});

test("validateConfig accepts partial and full valid configs", () => {
  assert.deepEqual(validateConfig({}), defaultConfig());
  assert.deepEqual(validateConfig({ ignore: ["  dist/** "], fail_on: "none" }), {
    ignore: ["dist/**"],
    disable_rules: [],
    fail_on: "none",
  });
  assert.deepEqual(
    validateConfig({
      ignore: ["aws_instance.*"],
      disable_rules: ["drift-detected", "plan-incomplete"],
      fail_on: "critical",
    }),
    {
      ignore: ["aws_instance.*"],
      disable_rules: ["drift-detected", "plan-incomplete"],
      fail_on: "critical",
    },
  );
  for (const failOn of FAIL_ON_VALUES) {
    assert.equal(validateConfig({ fail_on: failOn }).fail_on, failOn);
  }
});

test("validateConfig rejects invalid structures, keys and values", () => {
  const invalid: unknown[] = [
    null,
    [],
    "config",
    1,
    { unknown: true },
    { ignore: "aws_instance.*" },
    { ignore: [1] },
    { ignore: [""] },
    { ignore: ["  "] },
    { disable_rules: "drift-detected" },
    { disable_rules: [1] },
    { disable_rules: ["not-a-rule"] },
    { disable_rules: ["stateful-delete", "also-bad"] },
    { fail_on: "fatal" },
    { fail_on: 1 },
  ];
  for (const raw of invalid) {
    assert.throws(() => validateConfig(raw), ConfigError, JSON.stringify(raw));
  }
});

test("loadConfig uses defaults, discovers .tfdelta.json and loads explicit files", (t) => {
  const dir = tempDir(t);
  assert.deepEqual(loadConfig("", dir), defaultConfig());

  writeFileSync(
    path.join(dir, CONFIG_NAME),
    JSON.stringify({
      ignore: ["aws_instance.*"],
      disable_rules: ["drift-detected"],
      fail_on: "medium",
    }),
  );
  const discovered = loadConfig("", dir);
  assert.equal(discovered.fail_on, "medium");
  assert.deepEqual(discovered.ignore, ["aws_instance.*"]);
  assert.deepEqual(discovered.disable_rules, ["drift-detected"]);

  const explicit = path.join(dir, "custom.json");
  writeFileSync(explicit, JSON.stringify({ fail_on: "none" }));
  const loaded = loadConfig(explicit, dir);
  assert.equal(loaded.fail_on, "none");
  assert.deepEqual(loaded.ignore, []);
});

test("loadConfig reports missing, unreadable and invalid files", (t) => {
  const dir = tempDir(t);
  assert.throws(
    () => loadConfig(path.join(dir, "missing.json"), dir),
    /config file not found/,
  );
  const invalidJson = path.join(dir, "bad.json");
  writeFileSync(invalidJson, "{not json");
  assert.throws(
    () => loadConfig(invalidJson, dir),
    (error: unknown) =>
      error instanceof ConfigError && /invalid JSON/.test(error.message),
  );
  writeFileSync(path.join(dir, CONFIG_NAME), JSON.stringify({ fail_on: "fatal" }));
  assert.throws(() => loadConfig("", dir), ConfigError);
  const directory = path.join(dir, "as-dir.json");
  mkdirSync(directory);
  assert.throws(
    () => loadConfig(directory, dir),
    /config file not found/,
  );
  writeFileSync(
    path.join(dir, CONFIG_NAME),
    JSON.stringify({ disable_rules: ["nope"] }),
  );
  assert.throws(
    () => loadConfig("", dir),
    /unknown rule id/,
  );
});

test("addressMatches supports exact, *, ? and regex-special addresses", () => {
  const positives: Array<[string, string]> = [
    ["aws_instance.web", "aws_instance.web"],
    ["aws_s3_bucket.logs", "aws_s3_bucket.*"],
    ["aws_s3_bucket.logs", "*"],
    ["module.app.aws_s3_bucket.logs", "module.app.*"],
    ["data.aws_iam_policy_document.ci_admin", "data.aws_iam_policy_document.*"],
    ["aws_instance.web[0]", "aws_instance.web[?]"],
    ["aws_instance.web[0]", "aws_instance.web[0]"],
    ["module.a[0].aws_db_instance.main", "module.a[*].*"],
    ["aws_s3_bucket.logs", "  aws_s3_bucket.logs  "],
  ];
  for (const [address, pattern] of positives) {
    assert.equal(addressMatches(address, pattern), true, `${address} ~ ${pattern}`);
  }
  const negatives: Array<[string, string]> = [
    ["aws_instance.web", "aws_db_instance.web"],
    ["aws_instance.web", "aws_instance.web2"],
    ["aws_instance.web22", "aws_instance.web?"],
    ["aws_instance.web", "aws_instance.web?"],
    ["module.app.aws_instance.web", "module.dev.*"],
    ["aws_instance.web", ""],
    ["aws_instance.web", "   "],
  ];
  for (const [address, pattern] of negatives) {
    assert.equal(addressMatches(address, pattern), false, `${address} ~ ${pattern}`);
  }
});

test("isIgnoredAddress matches any pattern", () => {
  assert.equal(
    isIgnoredAddress("aws_instance.web", ["aws_s3_bucket.*", "aws_instance.*"]),
    true,
  );
  assert.equal(
    isIgnoredAddress("aws_instance.web", ["aws_s3_bucket.*", "data.*"]),
    false,
  );
  assert.equal(isIgnoredAddress("aws_instance.web", []), false);
});

test("the rule catalog is complete and internally consistent", () => {
  assert.equal(RULES.length, 11);
  assert.equal(FAIL_ON_VALUES.length, 5);
  assert.deepEqual([...SEVERITIES], ["critical", "high", "medium", "low"]);
  assert.equal(SEVERITY_RANK.critical > SEVERITY_RANK.high, true);
  assert.equal(SEVERITY_RANK.high > SEVERITY_RANK.medium, true);
  assert.equal(SEVERITY_RANK.medium > SEVERITY_RANK.low, true);
  const ids = new Set<string>();
  const categories = new Set<string>();
  for (const rule of RULES) {
    assert.equal(ids.has(rule.id), false, `duplicate ${rule.id}`);
    ids.add(rule.id);
    categories.add(rule.category);
    assert.ok(RULES_BY_ID[rule.id]);
    assert.ok(rule.title.length > 0);
    assert.ok(rule.description.length > 0);
    assert.ok(SEVERITIES.includes(rule.severity));
  }
  assert.equal(ids.size, 11);
  assert.deepEqual(
    [...categories].sort(),
    ["drift", "iam", "lifecycle", "network", "plan", "storage"],
  );
  assert.equal(RULES_BY_ID["not-a-rule"], undefined);
});

test("failsThreshold compares severity rank with fail_on", () => {
  const critical: Severity[] = ["critical"];
  const medium: Severity[] = ["medium"];
  const low: Severity[] = ["low"];
  assert.equal(failsThreshold([], "low"), false);
  assert.equal(failsThreshold(critical, "none"), false);
  assert.equal(failsThreshold(critical, "critical"), true);
  assert.equal(failsThreshold(critical, "low"), true);
  assert.equal(failsThreshold(medium, "high"), false);
  assert.equal(failsThreshold(medium, "medium"), true);
  assert.equal(failsThreshold(low, "medium"), false);
  assert.equal(failsThreshold(low, "low"), true);
});

test("isStatefulResourceType recognizes data stores and excludes config children", () => {
  const stateful = [
    "aws_db_instance",
    "aws_rds_cluster",
    "aws_dynamodb_table",
    "aws_s3_bucket",
    "aws_ebs_volume",
    "aws_efs_file_system",
    "aws_elasticache_replication_group",
    "aws_kms_key",
    "aws_secretsmanager_secret",
    "aws_cloudtrail",
    "azurerm_storage_account",
    "azurerm_storage_container",
    "azurerm_key_vault",
    "azurerm_cosmosdb_account",
    "azurerm_mssql_database",
    "google_storage_bucket",
    "google_sql_database_instance",
    "google_kms_crypto_key",
    "google_secret_manager_secret",
    "google_bigquery_dataset",
    "google_compute_disk",
  ];
  for (const type of stateful) {
    assert.equal(isStatefulResourceType(type), true, type);
  }
  const notStateful = [
    "",
    "aws_instance",
    "aws_security_group",
    "aws_iam_policy",
    "aws_s3_bucket_policy",
    "aws_s3_bucket_acl",
    "aws_s3_bucket_public_access_block",
    "aws_s3_bucket_versioning",
    "aws_iam_role",
    "azurerm_key_vault_access_policy",
    "google_storage_bucket_iam_member",
    "google_storage_bucket_iam_binding",
    "google_compute_firewall",
    "random_pet",
  ];
  for (const type of notStateful) {
    assert.equal(isStatefulResourceType(type), false, type);
  }
  assert.equal(isStatefulResourceType(" AWS_S3_BUCKET "), true);
});
