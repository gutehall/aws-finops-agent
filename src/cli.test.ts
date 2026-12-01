import { describe, expect, it, vi } from "vitest";
import { DEFAULT_OUT, formatSummary, parseCli, UsageError, warningsFrom } from "./cli.js";
import { Progress } from "./progress.js";
import type { ReportData, ReportFinding } from "./report.js";
import type { ServiceAnalysisResult } from "./types/dynamic-analysis.js";

describe("parseCli", () => {
  it("parses the documented invocations", () => {
    expect(parseCli(["--profile", "prod", "--out", "report.html", "--open"])).toMatchObject({ profile: "prod", out: "report.html", open: true });
    expect(parseCli(["--profile", "prod", "--regions", "eu-west-1,eu-north-1", "--days", "30", "--min-savings", "5"]))
      .toMatchObject({ regions: ["eu-west-1", "eu-north-1"], days: 30, minSavings: 5 });
    expect(parseCli(["--profile", "prod", "--service", "Amazon Simple Storage Service"])).toMatchObject({ service: "Amazon Simple Storage Service" });
    expect(parseCli(["--profile", "prod", "--no-llm"])).toMatchObject({ noLlm: true });
  });

  it("defaults concurrency to 4, days to 30, and the output file", () => {
    expect(parseCli([])).toEqual({
      profile: undefined, regions: undefined, days: 30, service: undefined, minSavings: 0, concurrency: 4,
      out: DEFAULT_OUT, json: undefined, open: false, noLlm: false,
    });
  });

  it("rejects bad values and unknown flags", () => {
    for (const argv of [["--days", "0"], ["--days", "1.5"], ["--concurrency", "-1"], ["--min-savings", "abc"], ["--min-savings", "-2"],
      ["--regions", ","], ["--regions", "eu-west-1;rm"], ["--profile", " "], ["--concurrency", "33"], ["--bogus"], ["stray"]]) {
      expect(() => parseCli(argv), argv.join(" ")).toThrow(UsageError);
    }
  });

  it("returns undefined for --help", () => {
    expect(parseCli(["--help"])).toBeUndefined();
  });
});

describe("warningsFrom", () => {
  it("turns failed analyzers into warnings and flags denials", () => {
    const result = (serviceName: string, analyzed: boolean, error?: string, region?: string): ServiceAnalysisResult => ({
      serviceName, analyzed, resourceCount: 0, totalMonthlyCost: 0, recommendations: [], wasteDetected: [], metrics: {}, analysisTime: 0, error, region,
    });
    expect(warningsFrom([
      result("Amazon ElastiCache", false, "User is not authorized to perform: elasticache:DescribeCacheClusters", "eu-north-1"),
      result("AWS Lambda", false, "Throttling"),
      result("Amazon Elastic Compute Cloud - Compute", true),
    ])).toEqual([
      "Access denied for Amazon ElastiCache in eu-north-1: User is not authorized to perform: elasticache:DescribeCacheClusters",
      "AWS Lambda: Throttling",
    ]);
  });
});

describe("formatSummary", () => {
  const finding = (n: number, extra: Partial<ReportFinding> = {}): ReportFinding => ({
    id: `f_${n}`, kind: "right-size", commitment: false, priority: "high", serviceName: "EC2", resourceId: `i-${n}`, resourceType: "EC2 Instance",
    monthlySavings: 100 - n, currentConfiguration: "m5.xlarge", recommendedConfiguration: "m5.large", reasoning: "", region: "eu-west-1", ...extra,
  });
  const data = {
    accountId: "123456789012", currency: "USD", spend: 1500,
    window: { start: "2026-10-26", end: "2026-11-25", days: 30 },
    savings: { total: 158, waste: 8, rightSizing: 150, commitment: 60, floor: 5 },
    llm: { status: "skipped", reason: "--no-llm", line: "LLM: skipped (--no-llm)" },
    warnings: ["x"],
    findings: [finding(1, { name: "web-1" }), finding(2, { commitment: true }), finding(3), finding(4), finding(5), finding(6)],
  } as unknown as ReportData;

  it("states account, spend, savings with the floor, the top five, the LLM line, and the path", () => {
    const text = formatSummary(data, "/tmp/r.html", "/tmp/r.json").join("\n");
    expect(text).toContain("Account: 123456789012");
    expect(text).toContain("Spend 2026-10-26 to 2026-11-25 (30 days): $1,500.00");
    expect(text).toContain("Estimated monthly savings: $158.00/mo, plus $60.00/mo from commitments (findings under $5.00/mo left out)");
    expect(text).toContain("Top 5:");
    expect(text).toContain("1. $99.00/mo  web-1 (i-1)");
    expect(text).toContain("[commitment]");
    expect(text).not.toContain("i-6");
    expect(text).toContain("LLM: skipped (--no-llm)");
    expect(text).toContain("Report: /tmp/r.html");
    expect(text).toContain("JSON: /tmp/r.json");
  });
});

describe("formatSummary zero-savings items", () => {
  it("leaves $0.00/mo findings out of the top list", () => {
    const f = (id: string, monthlySavings: number) => ({
      id, kind: "waste", commitment: false, serviceName: "S3", resourceId: id, wasteType: "unused", monthlySavings, region: "eu-west-1",
    });
    const data = {
      accountId: "1", currency: "USD", spend: 10, window: { start: "a", end: "b", days: 30 },
      savings: { total: 1, waste: 1, rightSizing: 0, commitment: 0, floor: 0 },
      llm: { status: "skipped", reason: "", line: "LLM" }, warnings: [],
      findings: [f("paid", 1), f("free-1", 0), f("free-2", 0)],
    } as unknown as ReportData;
    const text = formatSummary(data, "/tmp/r.html").join("\n");
    expect(text).toContain("Top 1:");
    expect(text).toContain("paid");
    expect(text).not.toContain("free-1");
  });
});

describe("Progress", () => {
  it("repeats a step still running after 15 seconds and stops when it ends", () => {
    vi.useFakeTimers();
    const lines: string[] = [];
    const progress = new Progress({ write: (l) => lines.push(l), now: () => Date.now() });
    const done = progress.start("Analyzer: EC2 (eu-west-1)");
    const quick = progress.start("Analyzer: S3 (global)");
    quick();
    vi.advanceTimersByTime(15_000);
    expect(lines).toEqual(["→ Analyzer: EC2 (eu-west-1)", "→ Analyzer: S3 (global)", "… still running (15s): Analyzer: EC2 (eu-west-1)"]);
    vi.advanceTimersByTime(5_000);
    const late = progress.start("Ollama: LLM verdicts 1/1 (3 findings)");
    vi.advanceTimersByTime(14_000);
    expect(lines.filter((l) => l.includes("Ollama"))).toHaveLength(1); // not repeated before its own 15 s
    vi.advanceTimersByTime(1_000);
    expect(lines.at(-1)).toBe("… still running (15s): Ollama: LLM verdicts 1/1 (3 findings)");
    done();
    late();
    const count = lines.length;
    vi.advanceTimersByTime(30_000);
    expect(lines).toHaveLength(count);
    vi.useRealTimers();
  });
});
