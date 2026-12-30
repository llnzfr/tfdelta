import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

import { FAIL_ON_VALUES, RULES_BY_ID } from "./rules.ts";
import type { FailOn } from "./types.ts";

export const CONFIG_NAME = ".tfdelta.json";
const ALLOWED_KEYS = new Set(["ignore", "disable_rules", "fail_on"]);

export interface Config {
  ignore: string[];
  disable_rules: string[];
  fail_on: FailOn;
}

export class ConfigError extends Error {}

export function defaultConfig(): Config {
  return { ignore: [], disable_rules: [], fail_on: "high" };
}

export function validateConfig(value: unknown): Config {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new ConfigError("config must be a JSON object");
  }
  const record = value as Record<string, unknown>;
  for (const key of Object.keys(record)) {
    if (!ALLOWED_KEYS.has(key)) {
      throw new ConfigError(`unknown config key(s): ${key}`);
    }
  }
  const config = defaultConfig();

  if ("ignore" in record) {
    const rawIgnore = record.ignore;
    if (
      !Array.isArray(rawIgnore) ||
      !rawIgnore.every(
        (item) => typeof item === "string" && item.trim().length > 0,
      )
    ) {
      throw new ConfigError("'ignore' must be a list of non-empty strings");
    }
    config.ignore = rawIgnore.map((item) => item.trim());
  }

  if ("disable_rules" in record) {
    const rawRules = record.disable_rules;
    if (
      !Array.isArray(rawRules) ||
      !rawRules.every((item) => typeof item === "string")
    ) {
      throw new ConfigError("'disable_rules' must be a list of rule ids");
    }
    const unknown = rawRules.filter((item) => !(item in RULES_BY_ID));
    if (unknown.length > 0) {
      throw new ConfigError(
        `unknown rule id(s) in disable_rules: ${unknown.join(", ")}`,
      );
    }
    config.disable_rules = [...rawRules];
  }

  if ("fail_on" in record) {
    const failOn = record.fail_on;
    if (typeof failOn !== "string" || !FAIL_ON_VALUES.includes(failOn as FailOn)) {
      throw new ConfigError(
        `'fail_on' must be one of: ${FAIL_ON_VALUES.join(", ")}`,
      );
    }
    config.fail_on = failOn as FailOn;
  }

  return config;
}

function readConfig(target: string): Config {
  let text: string;
  try {
    text = readFileSync(target, "utf8");
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new ConfigError(`cannot read config ${target}: ${reason}`);
  }
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    throw new ConfigError(`invalid JSON in ${target}: ${reason}`);
  }
  return validateConfig(data);
}

export function loadConfig(explicit: string, base: string): Config {
  if (explicit) {
    if (!existsSync(explicit) || !statSync(explicit).isFile()) {
      throw new ConfigError(`config file not found: ${explicit}`);
    }
    return readConfig(explicit);
  }
  const target = path.join(base, CONFIG_NAME);
  if (existsSync(target) && statSync(target).isFile()) {
    return readConfig(target);
  }
  return defaultConfig();
}

function escapeRegex(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Match a Terraform address against a simple glob (* and ? wildcards). */
export function addressMatches(address: string, pattern: string): boolean {
  const trimmed = pattern.trim();
  if (!trimmed) {
    return false;
  }
  const body = [...trimmed]
    .map((char) => {
      if (char === "*") {
        return ".*";
      }
      if (char === "?") {
        return ".";
      }
      return escapeRegex(char);
    })
    .join("");
  return new RegExp(`^${body}$`).test(address);
}

export function isIgnoredAddress(
  address: string,
  patterns: readonly string[],
): boolean {
  return patterns.some((pattern) => addressMatches(address, pattern));
}
