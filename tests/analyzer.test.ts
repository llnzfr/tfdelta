import assert from "node:assert/strict";
import { test } from "node:test";

import { analyzePlan } from "../src/analyzer.ts";
import {
  analyze,
  countRule,
  normalize,
  planObject,
  rc,
  withRule,
  type Json,
} from "./helpers.ts";

test("lifecycle: stateful and regular deletes", () => {
  const findings = analyze([
    rc("aws_db_instance", "aws_db_instance.main", ["delete"]),
    rc("aws_instance", "aws_instance.web", ["delete"]),
    rc("aws_s3_bucket", "aws_s3_bucket.old", ["delete"]),
  ]);
  assert.equal(countRule(findings, "stateful-delete"), 2);
  assert.equal(countRule(findings, "resource-delete"), 1);
  const main = withRule(findings, "stateful-delete").find(
    (finding) => finding.address === "aws_db_instance.main",
  );
  assert.ok(main);
  assert.equal(main.severity, "critical");
  assert.equal(main.category, "lifecycle");
  assert.equal(main.path, "plan.json");
  assert.equal(main.line, 1);
  assert.match(main.evidence, /actions=delete/);
  assert.match(main.evidence, /type=aws_db_instance/);
  const regular = withRule(findings, "resource-delete")[0];
  assert.equal(regular.severity, "medium");
});

test("lifecycle: replacements include action_reason and replace_paths", () => {
  const findings = analyze([
    rc(
      "aws_s3_bucket",
      "aws_s3_bucket.logs",
      ["delete", "create"],
      { bucket: "logs" },
      {
        action_reason: "replace_because_tainted",
        replace_paths: [["bucket"], ["tags", "owner"]],
      },
    ),
    rc(
      "aws_instance",
      "aws_instance.web",
      ["create", "delete"],
      { ami: "ami-1" },
      { replace_paths: [["ami"]] },
    ),
  ]);
  assert.equal(countRule(findings, "stateful-replace"), 1);
  assert.equal(countRule(findings, "resource-replace"), 1);
  assert.equal(countRule(findings, "stateful-delete"), 0);
  assert.equal(countRule(findings, "resource-delete"), 0);
  const stateful = withRule(findings, "stateful-replace")[0];
  assert.equal(stateful.severity, "high");
  assert.match(stateful.evidence, /actions=delete,create/);
  assert.match(stateful.evidence, /action_reason=replace_because_tainted/);
  assert.match(stateful.evidence, /replace_paths=bucket, tags\.owner/);
  const regular = withRule(findings, "resource-replace")[0];
  assert.equal(regular.severity, "medium");
  assert.match(regular.evidence, /replace_paths=ami/);
});

test("lifecycle: no-op, read, update, forget and data resources are ignored", () => {
  const findings = analyze([
    rc("aws_db_instance", "aws_db_instance.noop", ["no-op"], {
      storage_encrypted: false,
    }),
    rc("aws_db_instance", "aws_db_instance.read", ["read"]),
    rc("aws_db_instance", "aws_db_instance.update", ["update"]),
    rc("aws_s3_bucket", "aws_s3_bucket.forget", ["forget"]),
    rc("aws_s3_bucket", "data.aws_s3_bucket.lookup", ["delete"], null, {}, { mode: "data" }),
  ]);
  assert.deepEqual(findings, []);
});

test("ingress: aws_security_group admin, public and closed rules", () => {
  const cases: Array<{ ingress: Json[]; expected: string | null }> = [
    {
      ingress: [
        { protocol: "tcp", from_port: 22, to_port: 22, cidr_blocks: ["0.0.0.0/0"] },
      ],
      expected: "ingress-admin-open",
    },
    {
      ingress: [
        { protocol: "tcp", from_port: 3389, to_port: 3389, cidr_blocks: [], ipv6_cidr_blocks: ["::/0"] },
      ],
      expected: "ingress-admin-open",
    },
    {
      ingress: [
        { protocol: "tcp", from_port: 20, to_port: 25, cidr_blocks: ["0.0.0.0/0"] },
      ],
      expected: "ingress-admin-open",
    },
    {
      ingress: [
        { protocol: "-1", from_port: 0, to_port: 0, cidr_blocks: ["0.0.0.0/0"] },
      ],
      expected: "ingress-admin-open",
    },
    {
      ingress: [
        { protocol: "tcp", from_port: 443, to_port: 443, cidr_blocks: ["0.0.0.0/0"] },
      ],
      expected: "ingress-public",
    },
    {
      ingress: [
        { protocol: "tcp", from_port: 22, to_port: 22, cidr_blocks: ["10.0.0.0/8"] },
      ],
      expected: null,
    },
    { ingress: [], expected: null },
  ];
  for (const testCase of cases) {
    const findings = analyze([
      rc("aws_security_group", "aws_security_group.web", ["create"], {
        ingress: testCase.ingress,
      }),
    ]);
    if (testCase.expected === null) {
      assert.deepEqual(findings, [], JSON.stringify(testCase.ingress));
      continue;
    }
    assert.equal(findings.length, 1, JSON.stringify(testCase.ingress));
    assert.equal(findings[0].rule, testCase.expected);
    assert.equal(
      findings[0].severity,
      testCase.expected === "ingress-admin-open" ? "critical" : "high",
    );
    assert.equal(findings[0].category, "network");
    assert.match(findings[0].evidence, /world ingress/);
  }
  const admin = analyze([
    rc("aws_security_group", "aws_security_group.web", ["create"], {
      ingress: [
        { protocol: "tcp", from_port: 22, to_port: 22, cidr_blocks: ["0.0.0.0/0"] },
      ],
    }),
  ])[0];
  assert.match(admin.evidence, /tcp\/22/);
  assert.match(admin.evidence, /0\.0\.0\.0\/0/);
});

test("ingress: aws_security_group_rule and aws_vpc_security_group_ingress_rule", () => {
  const findings = analyze([
    rc("aws_security_group_rule", "aws_security_group_rule.ssh", ["create"], {
      type: "ingress",
      protocol: "tcp",
      from_port: 22,
      to_port: 22,
      cidr_blocks: ["0.0.0.0/0"],
    }),
    rc("aws_security_group_rule", "aws_security_group_rule.egress", ["create"], {
      type: "egress",
      protocol: "tcp",
      from_port: 22,
      to_port: 22,
      cidr_blocks: ["0.0.0.0/0"],
    }),
    rc(
      "aws_vpc_security_group_ingress_rule",
      "aws_vpc_security_group_ingress_rule.rdp",
      ["create"],
      {
        ip_protocol: "tcp",
        from_port: 3389,
        to_port: 3389,
        cidr_ipv4: "0.0.0.0/0",
      },
    ),
    rc(
      "aws_vpc_security_group_ingress_rule",
      "aws_vpc_security_group_ingress_rule.https",
      ["create"],
      {
        ip_protocol: "tcp",
        from_port: 443,
        to_port: 443,
        cidr_ipv6: "::/0",
      },
    ),
    rc(
      "aws_vpc_security_group_ingress_rule",
      "aws_vpc_security_group_ingress_rule.private",
      ["create"],
      {
        ip_protocol: "tcp",
        from_port: 22,
        to_port: 22,
        cidr_ipv4: "10.0.0.0/16",
      },
    ),
  ]);
  assert.equal(countRule(findings, "ingress-admin-open"), 2);
  assert.equal(countRule(findings, "ingress-public"), 1);
  const addresses = withRule(findings, "ingress-admin-open").map(
    (finding) => finding.address,
  );
  assert.deepEqual(addresses.sort(), [
    "aws_security_group_rule.ssh",
    "aws_vpc_security_group_ingress_rule.rdp",
  ]);
  assert.equal(
    withRule(findings, "ingress-public")[0].address,
    "aws_vpc_security_group_ingress_rule.https",
  );
});

test("ingress: azure network security rules", () => {
  const cases: Array<{ after: Json; expected: string | null }> = [
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "Tcp",
        source_address_prefix: "*",
        destination_port_range: "22",
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "*",
        source_address_prefixes: ["Internet"],
        destination_port_range: "20-25",
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "Tcp",
        source_address_prefix: "0.0.0.0/0",
        destination_port_range: "*",
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "Tcp",
        source_address_prefix: "any",
        destination_port_ranges: ["80", "3389"],
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "Tcp",
        source_address_prefix: "Internet",
        destination_port_range: "443",
      },
      expected: "ingress-public",
    },
    {
      after: {
        direction: "Inbound",
        access: "Deny",
        protocol: "Tcp",
        source_address_prefix: "*",
        destination_port_range: "22",
      },
      expected: null,
    },
    {
      after: {
        direction: "Outbound",
        access: "Allow",
        protocol: "Tcp",
        source_address_prefix: "*",
        destination_port_range: "22",
      },
      expected: null,
    },
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "Tcp",
        source_address_prefix: "10.0.0.0/8",
        destination_port_range: "22",
      },
      expected: null,
    },
    {
      after: {
        direction: "Inbound",
        access: "Allow",
        protocol: "Icmp",
        source_address_prefix: "*",
        destination_port_range: "*",
      },
      expected: "ingress-public",
    },
  ];
  for (const testCase of cases) {
    const findings = analyze([
      rc("azurerm_network_security_rule", "azurerm_network_security_rule.rule", ["create"], testCase.after),
    ]);
    if (testCase.expected === null) {
      assert.deepEqual(findings, [], JSON.stringify(testCase.after));
    } else {
      assert.equal(findings.length, 1, JSON.stringify(testCase.after));
      assert.equal(findings[0].rule, testCase.expected);
    }
  }
});

test("ingress: google compute firewall rules", () => {
  const cases: Array<{ after: Json; expected: string | null }> = [
    {
      after: {
        direction: "INGRESS",
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "tcp", ports: ["22"] }],
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        source_ranges: ["::/0"],
        allow: [{ protocol: "tcp" }],
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "all" }],
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "tcp", ports: ["20-30"] }],
      },
      expected: "ingress-admin-open",
    },
    {
      after: {
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "tcp", ports: ["80", "443"] }],
      },
      expected: "ingress-public",
    },
    {
      after: {
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "icmp" }],
      },
      expected: "ingress-public",
    },
    {
      after: {
        direction: "EGRESS",
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "tcp", ports: ["22"] }],
      },
      expected: null,
    },
    {
      after: {
        disabled: true,
        source_ranges: ["0.0.0.0/0"],
        allow: [{ protocol: "tcp", ports: ["22"] }],
      },
      expected: null,
    },
    {
      after: {
        source_ranges: ["10.0.0.0/8"],
        allow: [{ protocol: "tcp", ports: ["22"] }],
      },
      expected: null,
    },
  ];
  for (const testCase of cases) {
    const findings = analyze([
      rc("google_compute_firewall", "google_compute_firewall.rule", ["create"], testCase.after),
    ]);
    if (testCase.expected === null) {
      assert.deepEqual(findings, [], JSON.stringify(testCase.after));
    } else {
      assert.equal(findings.length, 1, JSON.stringify(testCase.after));
      assert.equal(findings[0].rule, testCase.expected);
    }
  }
});

test("ingress: one finding per resource prioritized to admin, only for changing resources", () => {
  const after = {
    ingress: [
      { protocol: "tcp", from_port: 443, to_port: 443, cidr_blocks: ["0.0.0.0/0"] },
      { protocol: "tcp", from_port: 22, to_port: 22, cidr_blocks: ["0.0.0.0/0"] },
    ],
  };
  const findings = analyze([
    rc("aws_security_group", "aws_security_group.web", ["create"], after),
    rc("aws_security_group", "aws_security_group.noop", ["no-op"], after),
    rc("aws_security_group", "aws_security_group.deleted", ["delete"], null),
  ]);
  const network = findings.filter((finding) => finding.category === "network");
  assert.equal(network.length, 1);
  assert.equal(network[0].rule, "ingress-admin-open");
  assert.equal(network[0].address, "aws_security_group.web");
  assert.equal(findings.some((finding) => finding.rule === "resource-delete"), true);
});

test("public-storage: s3 acl, public access block and bucket policy", () => {
  const findings = analyze([
    rc("aws_s3_bucket", "aws_s3_bucket.public_acl", ["create"], { acl: "public-read" }),
    rc("aws_s3_bucket", "aws_s3_bucket.private_acl", ["create"], { acl: "private" }),
    rc("aws_s3_bucket_acl", "aws_s3_bucket_acl.open", ["create"], { acl: "public-read-write" }),
    rc("aws_s3_bucket_public_access_block", "aws_s3_bucket_public_access_block.bad", ["create"], {
      block_public_acls: false,
      block_public_policy: true,
      ignore_public_acls: true,
      restrict_public_buckets: true,
    }),
    rc("aws_s3_bucket_public_access_block", "aws_s3_bucket_public_access_block.good", ["create"], {
      block_public_acls: true,
      block_public_policy: true,
      ignore_public_acls: true,
      restrict_public_buckets: true,
    }),
    rc("aws_s3_bucket_policy", "aws_s3_bucket_policy.star", ["create"], {
      policy: JSON.stringify({
        Version: "2012-10-17",
        Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::x/*" }],
      }),
    }),
    rc("aws_s3_bucket_policy", "aws_s3_bucket_policy.aws_star", ["create"], {
      policy: {
        Statement: { Effect: "Allow", Principal: { AWS: ["*"] }, Action: "s3:GetObject", Resource: "arn:aws:s3:::x/*" },
      },
    }),
    rc("aws_s3_bucket_policy", "aws_s3_bucket_policy.private", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws:iam::123456789012:root" }, Action: "s3:GetObject", Resource: "arn:aws:s3:::x/*" }],
      }),
    }),
    rc("aws_s3_bucket_policy", "aws_s3_bucket_policy.deny", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Deny", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::x/*" }],
      }),
    }),
    rc("aws_s3_bucket_policy", "aws_s3_bucket_policy.bad_json", ["create"], {
      policy: "{broken",
    }),
    rc("aws_s3_bucket", "aws_s3_bucket.noop", ["no-op"], { acl: "public-read" }),
  ]);
  const addresses = withRule(findings, "public-storage").map(
    (finding) => finding.address,
  );
  assert.deepEqual(addresses.sort(), [
    "aws_s3_bucket.public_acl",
    "aws_s3_bucket_acl.open",
    "aws_s3_bucket_policy.aws_star",
    "aws_s3_bucket_policy.star",
    "aws_s3_bucket_public_access_block.bad",
  ]);
  const block = withRule(findings, "public-storage").find(
    (finding) => finding.address === "aws_s3_bucket_public_access_block.bad",
  );
  assert.ok(block);
  assert.match(block.evidence, /block_public_acls=false/);
  for (const finding of findings) {
    assert.equal(finding.severity, "high");
    assert.equal(finding.category, "storage");
  }
});

test("public-storage: azure containers/accounts and gcp iam", () => {
  const findings = analyze([
    rc("azurerm_storage_container", "azurerm_storage_container.blob", ["create"], {
      container_access_type: "blob",
    }),
    rc("azurerm_storage_container", "azurerm_storage_container.container", ["create"], {
      container_access_type: "Container",
    }),
    rc("azurerm_storage_container", "azurerm_storage_container.private", ["create"], {
      container_access_type: "private",
    }),
    rc("azurerm_storage_account", "azurerm_storage_account.public", ["create"], {
      allow_nested_items_to_be_public: true,
    }),
    rc("azurerm_storage_account", "azurerm_storage_account.private", ["create"], {
      allow_nested_items_to_be_public: false,
    }),
    rc("google_storage_bucket_iam_member", "google_storage_bucket_iam_member.all", ["create"], {
      member: "allUsers",
    }),
    rc("google_storage_bucket_iam_member", "google_storage_bucket_iam_member.auth", ["create"], {
      member: "allAuthenticatedUsers",
    }),
    rc("google_storage_bucket_iam_member", "google_storage_bucket_iam_member.user", ["create"], {
      member: "user:ada@example.test",
    }),
    rc("google_storage_bucket_iam_binding", "google_storage_bucket_iam_binding.open", ["create"], {
      members: ["user:ada@example.test", "allUsers"],
    }),
    rc("google_storage_bucket_iam_policy", "google_storage_bucket_iam_policy.open", ["create"], {
      policy_data: JSON.stringify({
        bindings: [{ role: "roles/storage.objectViewer", members: ["allAuthenticatedUsers"] }],
      }),
    }),
    rc("google_storage_bucket_iam_policy", "google_storage_bucket_iam_policy.closed", ["create"], {
      policy_data: { bindings: [{ role: "roles/storage.objectViewer", members: ["user:ada@example.test"] }] },
    }),
  ]);
  assert.equal(countRule(findings, "public-storage"), 7);
  const addresses = withRule(findings, "public-storage").map(
    (finding) => finding.address,
  );
  assert.ok(addresses.includes("azurerm_storage_container.blob"));
  assert.ok(addresses.includes("azurerm_storage_container.container"));
  assert.ok(addresses.includes("azurerm_storage_account.public"));
  assert.ok(addresses.includes("google_storage_bucket_iam_member.all"));
  assert.ok(addresses.includes("google_storage_bucket_iam_member.auth"));
  assert.ok(addresses.includes("google_storage_bucket_iam_binding.open"));
  assert.ok(addresses.includes("google_storage_bucket_iam_policy.open"));
  assert.ok(!addresses.includes("azurerm_storage_container.private"));
  assert.ok(!addresses.includes("google_storage_bucket_iam_member.user"));
});

test("unencrypted-storage checks the five AWS encryption attributes", () => {
  const findings = analyze([
    rc("aws_ebs_volume", "aws_ebs_volume.bad", ["create"], { encrypted: false }),
    rc("aws_ebs_volume", "aws_ebs_volume.good", ["create"], { encrypted: true }),
    rc("aws_db_instance", "aws_db_instance.bad", ["create"], { storage_encrypted: false }),
    rc("aws_rds_cluster", "aws_rds_cluster.unset", ["create"], {}),
    rc("aws_efs_file_system", "aws_efs_file_system.bad", ["create"], { encrypted: false }),
    rc("aws_elasticache_replication_group", "aws_elasticache_replication_group.bad", ["create"], {
      at_rest_encryption_enabled: false,
    }),
    rc("aws_elasticache_replication_group", "aws_elasticache_replication_group.good", ["create"], {
      at_rest_encryption_enabled: true,
    }),
    rc("aws_ebs_volume", "aws_ebs_volume.unknown", ["create"], {}, {
      after_unknown: { encrypted: true },
    }),
    rc("aws_instance", "aws_instance.ignored", ["create"], { encrypted: false }),
    rc("aws_ebs_volume", "aws_ebs_volume.noop", ["no-op"], { encrypted: false }),
  ]);
  const addresses = withRule(findings, "unencrypted-storage").map(
    (finding) => finding.address,
  );
  assert.deepEqual(addresses.sort(), [
    "aws_db_instance.bad",
    "aws_ebs_volume.bad",
    "aws_efs_file_system.bad",
    "aws_elasticache_replication_group.bad",
    "aws_rds_cluster.unset",
  ]);
  const unset = withRule(findings, "unencrypted-storage").find(
    (finding) => finding.address === "aws_rds_cluster.unset",
  );
  assert.ok(unset);
  assert.equal(unset.evidence, "storage_encrypted=unset");
  assert.equal(unset.severity, "high");
});

test("iam-wildcard checks managed IAM policy resources and redacts policy text", () => {
  const secretsPolicy = JSON.stringify({
    Version: "2012-10-17",
    Statement: [
      {
        Sid: "canary-secret-value",
        Effect: "Allow",
        Action: "*",
        Resource: "*",
        Condition: { StringEquals: { "aws:PrincipalTag/note": "canary-condition-secret" } },
      },
    ],
  });
  const findings = analyze([
    rc("aws_iam_policy", "aws_iam_policy.admin", ["create"], { policy: secretsPolicy }),
    rc("aws_iam_role_policy", "aws_iam_role_policy.service_wild", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Allow", Action: ["s3:*", "s3:Get*"], Resource: "*" }],
      }),
    }),
    rc("aws_iam_user_policy", "aws_iam_user_policy.partial_wild", ["create"], {
      policy: {
        Statement: [{ Effect: "Allow", Action: "s3:Get*", Resource: "*" }],
      },
    }),
    rc("aws_iam_group_policy", "aws_iam_group_policy.scoped", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Allow", Action: "s3:*", Resource: "arn:aws:s3:::bucket/*" }],
      }),
    }),
    rc("aws_iam_policy", "aws_iam_policy.safe", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Allow", Action: ["s3:GetObject"], Resource: "arn:aws:s3:::bucket/*" }],
      }),
    }),
    rc("aws_iam_policy", "aws_iam_policy.deny", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Deny", Action: "*", Resource: "*" }],
      }),
    }),
    rc("aws_iam_policy", "aws_iam_policy.bad_json", ["create"], { policy: "{broken" }),
    rc("aws_iam_policy", "aws_iam_policy.action_star_scoped", ["create"], {
      policy: JSON.stringify({
        Statement: [{ Effect: "Allow", Action: "*", Resource: "arn:aws:s3:::bucket" }],
      }),
    }),
    rc("aws_iam_policy", "aws_iam_policy.noop", ["no-op"], { policy: secretsPolicy }),
  ]);
  const addresses = withRule(findings, "iam-wildcard").map(
    (finding) => finding.address,
  );
  assert.deepEqual(addresses.sort(), [
    "aws_iam_policy.action_star_scoped",
    "aws_iam_policy.admin",
    "aws_iam_role_policy.service_wild",
    "aws_iam_user_policy.partial_wild",
  ]);
  for (const finding of findings) {
    assert.equal(finding.severity, "critical");
    assert.equal(finding.category, "iam");
    assert.equal(finding.address.startsWith("data."), false);
  }
  const serviceWild = withRule(findings, "iam-wildcard").find(
    (finding) => finding.address === "aws_iam_role_policy.service_wild",
  );
  assert.ok(serviceWild);
  assert.match(serviceWild.evidence, /s3:\*/);
  const output = JSON.stringify(findings);
  assert.equal(output.includes("canary-secret-value"), false);
  assert.equal(output.includes("canary-condition-secret"), false);
  assert.equal(output.includes("arn:aws:s3:::bucket/*"), false);
});

test("iam-wildcard checks aws_iam_policy_document data resources in planned_values", () => {
  const findings = analyze([], {
    planned_values: {
      root_module: {
        resources: [
          {
            address: "data.aws_iam_policy_document.admin",
            mode: "data",
            type: "aws_iam_policy_document",
            name: "admin",
            values: {
              statement: [{ effect: "Allow", actions: ["*"], resources: ["*"] }],
            },
          },
          {
            address: "data.aws_iam_policy_document.safe",
            mode: "data",
            type: "aws_iam_policy_document",
            name: "safe",
            values: {
              statement: [{ effect: "Allow", actions: ["s3:GetObject"], resources: ["*"] }],
            },
          },
          {
            address: "data.aws_iam_policy_document.single",
            mode: "data",
            type: "aws_iam_policy_document",
            name: "single",
            values: {
              statement: { effect: "Allow", actions: ["iam:*"], resources: ["*"] },
            },
          },
          {
            address: "data.aws_iam_policy_document.deny",
            mode: "data",
            type: "aws_iam_policy_document",
            name: "deny",
            values: {
              statement: [{ effect: "Deny", actions: ["*"], resources: ["*"] }],
            },
          },
        ],
        child_modules: [
          {
            resources: [
              {
                address: "module.ci.data.aws_iam_policy_document.child_admin",
                mode: "data",
                type: "aws_iam_policy_document",
                name: "child_admin",
                values: {
                  statement: [{ effect: "Allow", actions: ["*"], resources: ["*"] }],
                },
              },
            ],
          },
        ],
      },
    },
  });
  const addresses = withRule(findings, "iam-wildcard").map(
    (finding) => finding.address,
  );
  assert.deepEqual(addresses.sort(), [
    "data.aws_iam_policy_document.admin",
    "data.aws_iam_policy_document.single",
    "module.ci.data.aws_iam_policy_document.child_admin",
  ]);
  const single = withRule(findings, "iam-wildcard").find(
    (finding) => finding.address === "data.aws_iam_policy_document.single",
  );
  assert.ok(single);
  assert.match(single.evidence, /iam:\*/);
  assert.match(single.message, /aws_iam_policy_document/);
});

test("drift-detected reports every resource_drift entry as low", () => {
  const findings = analyze([], {
    resource_drift: [
      rc("aws_s3_bucket", "aws_s3_bucket.assets", ["update"], { acl: "private" }),
      rc("aws_instance", "aws_instance.web", ["update"], { instance_type: "t3.small" }),
    ],
  });
  assert.equal(countRule(findings, "drift-detected"), 2);
  for (const finding of findings) {
    assert.equal(finding.severity, "low");
    assert.equal(finding.category, "drift");
    assert.match(finding.evidence, /actions=update/);
  }
  const empty = analyze([], { resource_drift: [] });
  assert.deepEqual(empty, []);
});

test("plan-incomplete reports errored=true and/or complete=false once", () => {
  const errored = analyze([], { errored: true });
  assert.equal(countRule(errored, "plan-incomplete"), 1);
  assert.equal(errored[0].severity, "high");
  assert.equal(errored[0].address, "plan");
  assert.equal(errored[0].evidence, "errored=true");

  const incomplete = analyze([], { complete: false });
  assert.equal(incomplete[0].evidence, "complete=false");

  const both = analyze([], { errored: true, complete: false });
  assert.equal(countRule(both, "plan-incomplete"), 1);
  assert.equal(both[0].evidence, "errored=true complete=false");

  assert.deepEqual(analyze([], { errored: false, complete: true }), []);
  assert.deepEqual(analyze([], {}), []);
});

test("disabled rules, address ignore globs and plan-incomplete filtering", () => {
  const changes = [
    rc("aws_db_instance", "aws_db_instance.main", ["delete"]),
    rc("aws_instance", "aws_instance.web", ["delete"]),
  ];
  const all = analyze(changes, { errored: true });
  assert.equal(all.length, 3);

  const disabled = analyze(changes, { errored: true }, {
    disabled: new Set(["stateful-delete", "plan-incomplete"]),
  });
  assert.deepEqual(disabled.map((finding) => finding.rule), ["resource-delete"]);

  const ignored = analyze(changes, { errored: true }, {
    ignore: ["aws_db_instance.*"],
  });
  assert.deepEqual(
    ignored.map((finding) => finding.rule).sort(),
    ["plan-incomplete", "resource-delete"],
  );

  const ignoreEverything = analyze(changes, { errored: true }, {
    ignore: ["*"],
  });
  assert.deepEqual(ignoreEverything.map((finding) => finding.rule), [
    "plan-incomplete",
  ]);
});

test("findings are sorted by severity, address and rule with stable fingerprints", () => {
  const changes = [
    rc("aws_instance", "aws_instance.z", ["delete"]),
    rc("aws_instance", "aws_instance.a", ["delete"]),
    rc("aws_db_instance", "aws_db_instance.main", ["delete"]),
    rc("aws_s3_bucket", "aws_s3_bucket.public", ["create"], { acl: "public-read" }),
    rc("aws_instance", "aws_instance.web", ["create"], {
      ingress: [],
    }),
  ];
  const extra = {
    resource_drift: [rc("aws_instance", "aws_instance.drift", ["update"])],
  };
  const first = analyze(changes, extra);
  const second = analyze(changes, extra);
  assert.deepEqual(
    first.map((finding) => finding.rule),
    [
      "stateful-delete",
      "public-storage",
      "resource-delete",
      "resource-delete",
      "drift-detected",
    ],
  );
  assert.deepEqual(
    first.filter((f) => f.rule === "resource-delete").map((f) => f.address),
    ["aws_instance.a", "aws_instance.z"],
  );
  assert.deepEqual(
    first.map((f) => f.fingerprint),
    second.map((f) => f.fingerprint),
  );
  for (const finding of first) {
    assert.match(finding.fingerprint, /^[0-9a-f]{16}$/);
  }
});

test("analyzePlan never includes raw attribute values or policy text in findings", () => {
  const plan = normalize(
    [
      rc(
        "aws_iam_policy",
        "aws_iam_policy.admin",
        ["create"],
        {
          policy: JSON.stringify({
            Version: "2012-10-17",
            Statement: [
              {
                Effect: "Allow",
                Action: "*",
                Resource: "*",
                Condition: { StringEquals: { "secret:token": "policy-canary-value" } },
              },
            ],
          }),
        },
      ),
      rc(
        "aws_ebs_volume",
        "aws_ebs_volume.data",
        ["create"],
        { encrypted: false, tags: { note: "attribute-canary-value" } },
      ),
      rc(
        "aws_s3_bucket",
        "aws_s3_bucket.assets",
        ["no-op"],
        { acl: "private", tags: { note: "noop-canary-value" } },
      ),
    ],
    {
      resource_drift: [
        rc("aws_s3_bucket", "aws_s3_bucket.assets", ["update"], {
          tags: { note: "drift-canary-value" },
        }),
      ],
    },
  );
  const findings = analyzePlan(plan, "plan.json");
  const rendered = JSON.stringify(findings);
  for (const canary of [
    "policy-canary-value",
    "attribute-canary-value",
    "noop-canary-value",
    "drift-canary-value",
    "arn:aws",
  ]) {
    assert.equal(rendered.includes(canary), false, canary);
  }
  assert.ok(findings.length >= 3);
  assert.ok(planObject().format_version);
});
