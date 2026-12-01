#!/usr/bin/env node
/**
 * aws-finops-agent: a read-only cost scan of one AWS account, written as a self-contained HTML page.
 * Flags are parsed first; only then is the ScanContext built with the profile and regions.
 */
import { spawn } from "node:child_process";
import { realpathSync } from "node:fs";
import { writeFile } from "node:fs/promises";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { GetCallerIdentityCommand, STSClient } from "@aws-sdk/client-sts";
import { analyzeServices } from "./analyze.js";
import { defaultRegions, ScanContext } from "./aws/context.js";
import { DEFAULT_DAYS, discoverServices } from "./discovery.js";
import { LLMClient } from "./llm.js";
import { Progress } from "./progress.js";
import { buildReport, money, renderHtml, renderJson, type ReportData } from "./report.js";
import { reviewFindings } from "./review.js";
import { DEFAULT_CONCURRENCY } from "./services/analyzer-registry.js";
import type { ServiceAnalysisResult } from "./types/dynamic-analysis.js";

export const DEFAULT_OUT = "aws-finops-report.html";
const TOP_ITEMS = 5;
const MAX_CONCURRENCY = 32;

export const USAGE = `Usage: aws-finops-agent [options]

Scan one AWS account read-only and write a self-contained HTML savings report.

Options:
  --profile <name>        AWS profile from the shared config (default: the default credential chain)
  --regions <a,b,...>     Regions to scan (default: the profile's region, else eu-west-1)
  --days <n>              Cost Explorer window in days (default: ${DEFAULT_DAYS})
  --service <name>        Analyze only this Cost Explorer service, e.g. "Amazon Simple Storage Service"
  --min-savings <amount>  Leave out findings below this monthly amount (default: 0)
  --concurrency <n>       Analyzers in flight at once (default: ${DEFAULT_CONCURRENCY})
  --out <file>            HTML report path (default: ${DEFAULT_OUT})
  --json <file>           Also write the result, with LLM labels, as JSON
  --open                  Open the HTML report when done
  --no-llm                Skip the local model review
  -h, --help              Show this help
`;

export class UsageError extends Error {}

export interface CliOptions {
  profile?: string;
  regions?: string[];
  days: number;
  service?: string;
  minSavings: number;
  concurrency: number;
  out: string;
  json?: string;
  open: boolean;
  noLlm: boolean;
}

/** Parse flags. Throws UsageError on anything it cannot use; returns undefined for --help. */
export function parseCli(argv: readonly string[]): CliOptions | undefined {
  let values;
  try {
    ({ values } = parseArgs({
      args: [...argv],
      strict: true,
      allowPositionals: false,
      options: {
        profile: { type: "string" },
        regions: { type: "string" },
        days: { type: "string" },
        service: { type: "string" },
        "min-savings": { type: "string" },
        concurrency: { type: "string" },
        out: { type: "string" },
        json: { type: "string" },
        open: { type: "boolean", default: false },
        "no-llm": { type: "boolean", default: false },
        help: { type: "boolean", short: "h", default: false },
      },
    }));
  } catch (error) {
    throw new UsageError(error instanceof Error ? error.message : String(error));
  }
  if (values.help) return undefined;

  const regions = values.regions?.split(",").map((r) => r.trim()).filter(Boolean);
  if (values.regions !== undefined && (!regions || regions.length === 0)) throw new UsageError("--regions needs at least one region");
  for (const region of regions ?? []) {
    if (!/^[a-z]{2}(-[a-z]+)+-\d+$/.test(region)) throw new UsageError(`--regions: not a region name: ${region}`);
  }
  const profile = values.profile?.trim();
  if (values.profile !== undefined && !profile) throw new UsageError("--profile needs a name");
  const service = values.service?.trim();
  if (values.service !== undefined && !service) throw new UsageError("--service needs a Cost Explorer service name");

  return {
    profile,
    regions: regions ? [...new Set(regions)] : undefined,
    days: positiveInt("--days", values.days, DEFAULT_DAYS),
    service,
    minSavings: nonNegative("--min-savings", values["min-savings"], 0),
    concurrency: positiveInt("--concurrency", values.concurrency, DEFAULT_CONCURRENCY, MAX_CONCURRENCY),
    out: values.out?.trim() || DEFAULT_OUT,
    json: values.json?.trim() || undefined,
    open: values.open,
    noLlm: values["no-llm"],
  };
}

function positiveInt(flag: string, raw: string | undefined, fallback: number, max = Number.MAX_SAFE_INTEGER): number {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (!/^\d+$/.test(raw.trim()) || !Number.isSafeInteger(n) || n < 1) throw new UsageError(`${flag} must be a positive whole number, got ${raw}`);
  if (n > max) throw new UsageError(`${flag} must be at most ${max}, got ${raw}`);
  return n;
}

function nonNegative(flag: string, raw: string | undefined, fallback: number): number {
  if (raw === undefined) return fallback;
  const n = Number(raw);
  if (raw.trim() === "" || !Number.isFinite(n) || n < 0) throw new UsageError(`${flag} must be a number of at least 0, got ${raw}`);
  return n;
}

/** Failed analyzers become warnings; the other analyzers have already continued. */
export function warningsFrom(results: readonly ServiceAnalysisResult[]): string[] {
  return results
    .filter((r) => !r.analyzed && r.error)
    .map((r) => {
      const where = `${r.serviceName}${r.region ? ` in ${r.region}` : ""}`;
      return /AccessDenied|not authorized|UnauthorizedOperation/i.test(r.error!)
        ? `Access denied for ${where}: ${r.error}`
        : `${where}: ${r.error}`;
    });
}

/** The closing summary: account, spend, savings with its floor, top items, LLM line, and paths. */
export function formatSummary(data: ReportData, htmlPath: string, jsonPath?: string): string[] {
  const c = data.currency;
  const floor = data.savings.floor > 0 ? ` (findings under ${money(data.savings.floor, c)}/mo left out)` : "";
  const commitment = data.savings.commitment > 0 ? `, plus ${money(data.savings.commitment, c)}/mo from commitments` : "";
  const lines = [
    "",
    `Account: ${data.accountId}`,
    `Spend ${data.window.start} to ${data.window.end} (${data.window.days} days): ${money(data.spend, c)}`,
    `Estimated monthly savings: ${money(data.savings.total, c)}/mo${commitment}${floor}`,
  ];
  const top = data.findings.filter((f) => f.monthlySavings > 0).slice(0, TOP_ITEMS);
  if (top.length === 0) {
    lines.push("Top items: none");
  } else {
    lines.push(`Top ${top.length}:`);
    top.forEach((f, i) => {
      const who = f.name ? `${f.name} (${f.resourceId})` : f.resourceId;
      const what = f.kind === "waste" ? f.wasteType : `${f.currentConfiguration} -> ${f.recommendedConfiguration}`;
      lines.push(`  ${i + 1}. ${money(f.monthlySavings, c)}/mo  ${who}  ${f.serviceName}${f.region ? ` ${f.region}` : ""}  ${what}${f.commitment ? " [commitment]" : ""}`);
    });
  }
  lines.push(data.llm.line);
  if (data.warnings.length > 0) lines.push(`Warnings: ${data.warnings.length} (listed in the report's Spend view)`);
  lines.push(`Report: ${htmlPath}`);
  if (jsonPath) lines.push(`JSON: ${jsonPath}`);
  return lines;
}

function openFile(path: string): void {
  const [command, args] =
    process.platform === "darwin" ? ["open", [path]] :
    // explorer.exe takes the path as one argument; going through cmd would let `&` or `^` in it run commands.
    process.platform === "win32" ? ["explorer.exe", [path]] :
    ["xdg-open", [path]];
  const child = spawn(command, args, { detached: true, stdio: "ignore" });
  child.on("error", () => process.stderr.write(`Could not open ${path}; open it yourself.\n`));
  child.unref();
}

/** Run one scan. Returns the exit code. */
export async function main(argv: readonly string[]): Promise<number> {
  let options: CliOptions | undefined;
  try {
    options = parseCli(argv);
  } catch (error) {
    process.stderr.write(`${(error as Error).message}\n\n${USAGE}`);
    return 2;
  }
  if (!options) {
    process.stdout.write(USAGE);
    return 0;
  }

  const progress = new Progress();
  const regions = options.regions ?? (await defaultRegions(options.profile));
  const ctx = new ScanContext({ profile: options.profile, region: regions[0]! });
  try {
    progress.info(`Profile: ${options.profile ?? "default credential chain"} · regions: ${regions.join(", ")}`);
    const warnings: string[] = [];

    let accountId = "unknown";
    try {
      accountId = (await ctx.global(STSClient).send(new GetCallerIdentityCommand({}))).Account ?? "unknown";
    } catch (error) {
      warnings.push(`Could not read the account id (sts:GetCallerIdentity): ${(error as Error).name}`);
    }

    const discovering = progress.start(`Cost Explorer: billed services over ${options.days} days`);
    let inventory;
    try {
      inventory = await discoverServices(ctx, options.days);
    } catch (error) {
      process.stderr.write(`Cost Explorer failed (ce:GetCostAndUsage): ${(error as Error).message}\n`);
      return 1;
    } finally {
      discovering();
    }
    for (const s of inventory.services) {
      progress.info(`  ${s.serviceName}: ${money(s.spend, inventory.currency)}${s.hasAnalyzer ? "" : " (no analyzer)"}`);
    }

    let toAnalyze = inventory.services;
    if (options.service) {
      toAnalyze = inventory.services.filter((s) => s.serviceName === options.service);
      if (toAnalyze.length === 0) {
        process.stderr.write(`--service: "${options.service}" has no spend in the window. Billed services:\n${inventory.services.map((s) => `  ${s.serviceName}`).join("\n")}\n`);
        return 1;
      }
      if (!toAnalyze[0]!.hasAnalyzer) warnings.push(`--service: no analyzer covers ${options.service}; it is listed under Spend only.`);
    }

    const results = await analyzeServices(ctx, toAnalyze, {
      regions,
      concurrency: options.concurrency,
      onAnalyzer: (name, region) => progress.start(`Analyzer: ${name}${region ? ` (${region})` : " (global)"}`),
    });
    warnings.push(...warningsFrom(results));

    let llmStep: (() => void) | undefined;
    // With --service, the model's notes cover that service only, like the analyzers.
    const review = await reviewFindings(new LLMClient(), results, toAnalyze, {
      noLlm: options.noLlm,
      onCall: (label) => {
        llmStep?.();
        llmStep = progress.start(`Ollama: ${label}`);
      },
    });
    llmStep?.();

    const data = buildReport({
      accountId, profile: options.profile, regions, inventory, results, review, warnings, minSavings: options.minSavings,
    });
    const htmlPath = resolve(options.out);
    await writeFile(htmlPath, renderHtml(data), "utf8");
    const jsonPath = options.json ? resolve(options.json) : undefined;
    if (jsonPath) await writeFile(jsonPath, renderJson(data), "utf8");

    process.stdout.write(`${formatSummary(data, htmlPath, jsonPath).join("\n")}\n`);
    if (options.open) openFile(htmlPath);
    return 0;
  } finally {
    progress.stop();
    ctx.destroy();
  }
}

function isEntryPoint(): boolean {
  try {
    return process.argv[1] !== undefined && realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isEntryPoint()) {
  main(process.argv.slice(2)).then(
    (code) => { process.exitCode = code; },
    (error: unknown) => {
      process.stderr.write(`aws-finops-agent: ${error instanceof Error ? error.message : String(error)}\n`);
      process.exitCode = 1;
    },
  );
}
