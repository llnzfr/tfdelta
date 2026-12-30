import {
  existsSync,
  mkdirSync,
  readFileSync,
  statSync,
  writeFileSync,
} from "node:fs";
import path from "node:path";

import { analyzePlan } from "./analyzer.ts";
import { CONFIG_NAME, defaultConfig, loadConfig } from "./config.ts";
import { parsePlanJson } from "./plan.ts";
import {
  FORMATS,
  VERSION,
  WATERMARK,
  buildReport,
  renderReport,
  type Format,
} from "./report.ts";
import {
  FAIL_ON_VALUES,
  RULES,
  SEVERITIES,
  failsThreshold,
} from "./rules.ts";
import type { FailOn } from "./types.ts";

export interface CliIO {
  stdout: (text: string) => void;
  stderr: (text: string) => void;
  readStdin: () => string;
  cwd: () => string;
}

const defaultIO: CliIO = {
  stdout: (text) => {
    process.stdout.write(text);
  },
  stderr: (text) => {
    process.stderr.write(text);
  },
  readStdin: () => readFileSync(0, "utf8"),
  cwd: () => process.cwd(),
};

const USAGE = `tfdelta — offline reviewer for terraform show -json plans

Usage:
  tfdelta scan PLAN.json|- [--format text|json|sarif] [--out FILE]
                 [--fail-on critical|high|medium|low|none] [--config FILE]
                 [--exclude ADDRESS_GLOB]
  tfdelta rules [--json]
  tfdelta init [--repo DIR] [--force]
  tfdelta --version
`;

const SCAN_USAGE = `Usage: tfdelta scan PLAN.json|- [options]

Options:
  --format text|json|sarif   Report format (default text)
  --out FILE                 Write the report to FILE instead of stdout
  --fail-on LEVEL            Lowest severity that exits 1 (critical, high, medium, low, none)
  --config FILE              Explicit config file (default .tfdelta.json next to the plan or in cwd)
  --exclude ADDRESS_GLOB     Extra ignore pattern for resource addresses (repeatable)
  --help                     Show this help
`;

interface ScanOptions {
  format: Format;
  out: string;
  failOn: string;
  configPath: string;
  excludes: string[];
  paths: string[];
}

function parseScanArgs(args: readonly string[]): {
  options: ScanOptions;
  help: boolean;
} {
  const options: ScanOptions = {
    format: "text",
    out: "",
    failOn: "",
    configPath: "",
    excludes: [],
    paths: [],
  };
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--help" || arg === "-h") {
      return { options, help: true };
    }
    if (!arg.startsWith("--")) {
      options.paths.push(arg);
      continue;
    }
    let name = arg;
    let value: string | undefined;
    const eq = arg.indexOf("=");
    if (eq >= 0) {
      name = arg.slice(0, eq);
      value = arg.slice(eq + 1);
    }
    if (
      !["--format", "--out", "--fail-on", "--config", "--exclude"].includes(name)
    ) {
      throw new Error(`unknown option ${name}`);
    }
    if (value === undefined) {
      const next = args[index + 1];
      if (next === undefined) {
        throw new Error(`option ${name} needs a value`);
      }
      index++;
      value = next;
    }
    switch (name) {
      case "--format":
        if (!FORMATS.includes(value as Format)) {
          throw new Error(`unknown format: ${value}`);
        }
        options.format = value as Format;
        break;
      case "--out":
        options.out = value;
        break;
      case "--fail-on":
        options.failOn = value;
        break;
      case "--config":
        options.configPath = value;
        break;
      case "--exclude":
        if (value !== "") {
          options.excludes.push(value);
        }
        break;
    }
  }
  return { options, help: false };
}

function resolveFromCwd(value: string, cwd: string): string {
  return path.isAbsolute(value) ? value : path.resolve(cwd, value);
}

function runScan(args: readonly string[], io: CliIO): number {
  const { options, help } = parseScanArgs(args);
  if (help) {
    io.stdout(SCAN_USAGE);
    return 0;
  }
  if (options.failOn && !FAIL_ON_VALUES.includes(options.failOn as FailOn)) {
    throw new Error(`invalid --fail-on value: ${options.failOn}`);
  }
  if (options.paths.length === 0) {
    throw new Error("scan expects a plan file (use - for stdin)");
  }
  if (options.paths.length > 1) {
    throw new Error("scan accepts exactly one plan file");
  }
  const planArg = options.paths[0];
  const cwd = io.cwd();
  let text: string;
  let base: string;
  let source: string;
  if (planArg === "-") {
    text = io.readStdin();
    base = cwd;
    source = "<stdin>";
  } else {
    const resolved = resolveFromCwd(planArg, cwd);
    if (!existsSync(resolved) || !statSync(resolved).isFile()) {
      throw new Error(`plan file not found: ${planArg}`);
    }
    text = readFileSync(resolved, "utf8");
    base = path.dirname(resolved);
    source = planArg.replace(/\\/g, "/");
  }
  const configPath = options.configPath
    ? resolveFromCwd(options.configPath, cwd)
    : "";
  const config = loadConfig(configPath, base);
  const failOn = (options.failOn || config.fail_on) as FailOn;
  const disabled = new Set(config.disable_rules);
  const ignore = [...config.ignore, ...options.excludes];
  const plan = parsePlanJson(text);
  const findings = analyzePlan(plan, source, { disabled, ignore });
  const report = buildReport(
    findings,
    plan,
    source,
    failOn,
    config.disable_rules,
  );
  const rendered = renderReport(report, options.format);
  if (options.out) {
    const outPath = resolveFromCwd(options.out, cwd);
    mkdirSync(path.dirname(outPath), { recursive: true });
    writeFileSync(outPath, rendered, "utf8");
  } else {
    io.stdout(rendered);
  }
  return failsThreshold(
    findings.map((finding) => finding.severity),
    failOn,
  )
    ? 1
    : 0;
}

function runRules(args: readonly string[], io: CliIO): number {
  let jsonOut = false;
  for (const arg of args) {
    if (arg === "--json") {
      jsonOut = true;
    } else if (arg === "--help" || arg === "-h") {
      io.stdout("Usage: tfdelta rules [--json]\n");
      return 0;
    } else {
      throw new Error(`unknown rules option "${arg}"`);
    }
  }
  if (jsonOut) {
    const payload = RULES.map((rule) => ({
      id: rule.id,
      title: rule.title,
      severity: rule.severity,
      category: rule.category,
      description: rule.description,
    }));
    io.stdout(JSON.stringify(payload, null, 2) + "\n");
    return 0;
  }
  const lines = [`tfdelta rules (${RULES.length})`];
  for (const severity of SEVERITIES) {
    for (const rule of RULES) {
      if (rule.severity !== severity) {
        continue;
      }
      lines.push(
        `  [${severity.toUpperCase().padEnd(8)}] ${rule.id} — ${rule.title} (${rule.category})`,
      );
      lines.push(`           ${rule.description}`);
    }
  }
  io.stdout(lines.join("\n") + "\n");
  return 0;
}

function runInit(args: readonly string[], io: CliIO): number {
  let repo = ".";
  let force = false;
  for (let index = 0; index < args.length; index++) {
    const arg = args[index];
    if (arg === "--force") {
      force = true;
    } else if (arg === "--help" || arg === "-h") {
      io.stdout("Usage: tfdelta init [--repo DIR] [--force]\n");
      return 0;
    } else if (arg === "--repo") {
      const next = args[index + 1];
      if (next === undefined) {
        throw new Error("option --repo needs a value");
      }
      index++;
      repo = next;
    } else if (arg.startsWith("--repo=")) {
      repo = arg.slice("--repo=".length);
    } else {
      throw new Error(`unknown init option "${arg}"`);
    }
  }
  const repoPath = resolveFromCwd(repo, io.cwd());
  if (!existsSync(repoPath) || !statSync(repoPath).isDirectory()) {
    throw new Error(`repository directory not found: ${repo}`);
  }
  const target = path.join(repoPath, CONFIG_NAME);
  if (existsSync(target) && !force) {
    throw new Error(`${target} already exists (use --force to overwrite)`);
  }
  writeFileSync(target, JSON.stringify(defaultConfig(), null, 2) + "\n", "utf8");
  io.stdout(`wrote ${target}\n`);
  return 0;
}

function dispatch(args: readonly string[], io: CliIO): number {
  if (args.length === 0) {
    io.stdout(USAGE);
    return 0;
  }
  const [command, ...rest] = args;
  switch (command) {
    case "--version":
    case "-version":
    case "version":
      io.stdout(`tfdelta ${VERSION} (${WATERMARK})\n`);
      return 0;
    case "help":
    case "--help":
    case "-h":
      io.stdout(USAGE);
      return 0;
    case "scan":
      return runScan(rest, io);
    case "rules":
      return runRules(rest, io);
    case "init":
      return runInit(rest, io);
    default:
      throw new Error(`unknown command "${command}"`);
  }
}

/** Execute the CLI and return the process exit code. */
export function run(args: readonly string[], partialIO: Partial<CliIO> = {}): number {
  const io: CliIO = { ...defaultIO, ...partialIO };
  try {
    return dispatch(args, io);
  } catch (error) {
    const message = error instanceof Error ? error.message : String(error);
    io.stderr(`tfdelta: error: ${message}\n`);
    return 2;
  }
}
