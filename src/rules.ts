import type { FailOn, Rule, Severity } from "./types.ts";

export const SEVERITIES: readonly Severity[] = ["critical", "high", "medium", "low"];
export const FAIL_ON_VALUES: readonly FailOn[] = [...SEVERITIES, "none"];
export const SEVERITY_RANK: Record<Severity, number> = {
  low: 0,
  medium: 1,
  high: 2,
  critical: 3,
};

export const RULES: readonly Rule[] = [
  {
    id: "stateful-delete",
    title: "Stateful resource is destroyed",
    severity: "critical",
    category: "lifecycle",
    description:
      "The plan destroys a data store, bucket, disk, key, secret, log or backup resource. Check backups and confirm the deletion is intentional.",
  },
  {
    id: "resource-delete",
    title: "Resource is destroyed",
    severity: "medium",
    category: "lifecycle",
    description:
      "The plan destroys a non-stateful resource. Review the address and action list before applying.",
  },
  {
    id: "stateful-replace",
    title: "Stateful resource is replaced",
    severity: "high",
    category: "lifecycle",
    description:
      "The plan destroys and recreates a stateful resource. Replacement can lose data or change identity; review action_reason and replace_paths.",
  },
  {
    id: "resource-replace",
    title: "Resource is replaced",
    severity: "medium",
    category: "lifecycle",
    description:
      "The plan destroys and recreates a non-stateful resource. Review the replacement reason and changed paths.",
  },
  {
    id: "ingress-admin-open",
    title: "Admin port open to the internet",
    severity: "critical",
    category: "network",
    description:
      "An inbound rule allows the world (0.0.0.0/0, ::/0, *, Internet or any) to reach an administrative port (22 or 3389) or all ports/protocols.",
  },
  {
    id: "ingress-public",
    title: "Ingress open to the internet",
    severity: "high",
    category: "network",
    description:
      "An inbound rule allows the world to reach the resource on a non-administrative port. Confirm the exposure is intended and restricted by other controls.",
  },
  {
    id: "public-storage",
    title: "Storage may allow public access",
    severity: "high",
    category: "storage",
    description:
      "An S3, Azure Storage or GCS resource enables public ACLs, anonymous container access or public bucket IAM members.",
  },
  {
    id: "unencrypted-storage",
    title: "Storage encryption is not enabled",
    severity: "high",
    category: "storage",
    description:
      "An AWS storage resource does not set its encryption attribute to true in the planned values (EBS, RDS, EFS or ElastiCache).",
  },
  {
    id: "iam-wildcard",
    title: "IAM policy allows wildcard permissions",
    severity: "critical",
    category: "iam",
    description:
      "An Allow statement uses Action \"*\", or a wildcard action with Resource \"*\". Generated aws_iam_policy_document data resources in planned_values are also checked.",
  },
  {
    id: "drift-detected",
    title: "Resource drift detected",
    severity: "low",
    category: "drift",
    description:
      "Terraform reported this resource in resource_drift because its remote state differs from the configuration.",
  },
  {
    id: "plan-incomplete",
    title: "Plan is errored or incomplete",
    severity: "high",
    category: "plan",
    description:
      "The plan JSON reports errored=true or complete=false. Do not apply an incomplete plan; review the Terraform errors first.",
  },
];

export const RULES_BY_ID: Record<string, Rule> = {};
for (const rule of RULES) {
  RULES_BY_ID[rule.id] = rule;
}

const NON_DATA_SUFFIXES = [
  "_policy",
  "_acl",
  "_public_access_block",
  "_versioning",
  "_website_configuration",
  "_cors_configuration",
  "_lifecycle_configuration",
  "_notification",
  "_logging",
  "_metric",
  "_replication_configuration",
  "_ownership_controls",
  "_request_payment_configuration",
  "_accelerate_configuration",
  "_intelligent_tiering_configuration",
  "_inventory",
  "_object_lock_configuration",
  "_access_policy",
  "_iam_member",
  "_iam_binding",
  "_iam_policy",
];

const STATEFUL_PATTERNS = [
  "db_instance",
  "rds_cluster",
  "dynamodb_table",
  "s3_bucket",
  "ebs_volume",
  "efs_file_system",
  "elasticache",
  "kms_key",
  "kms_crypto_key",
  "secretsmanager_secret",
  "cloudtrail",
  "flow_log",
  "backup_vault",
  "redshift_cluster",
  "opensearch_domain",
  "elasticsearch_domain",
  "cloudwatch_log_group",
  "storage_account",
  "storage_container",
  "mssql_server",
  "mssql_database",
  "key_vault",
  "cosmosdb_account",
  "postgresql_flexible_server",
  "mysql_flexible_server",
  "managed_disk",
  "recovery_services_vault",
  "sql_database_instance",
  "storage_bucket",
  "bigquery_dataset",
  "secret_manager",
  "compute_disk",
  "firestore_database",
  "spanner_instance",
];

/** True for data stores, buckets, disks, keys, secrets, logs and backups. */
export function isStatefulResourceType(resourceType: string): boolean {
  const lower = resourceType.trim().toLowerCase();
  if (!lower) {
    return false;
  }
  if (NON_DATA_SUFFIXES.some((suffix) => lower.endsWith(suffix))) {
    return false;
  }
  return STATEFUL_PATTERNS.some(
    (pattern) =>
      lower === pattern || lower.startsWith(pattern) || lower.includes(pattern),
  );
}

/** True when any finding severity reaches the fail_on threshold. */
export function failsThreshold(
  severities: Iterable<Severity>,
  failOn: FailOn,
): boolean {
  if (failOn === "none") {
    return false;
  }
  const threshold = SEVERITY_RANK[failOn];
  for (const severity of severities) {
    if (SEVERITY_RANK[severity] >= threshold) {
      return true;
    }
  }
  return false;
}
