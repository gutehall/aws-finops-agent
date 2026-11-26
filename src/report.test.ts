import { describe, expect, it } from "vitest";
import type { BilledService, Inventory } from "./discovery.js";
import { NO_LLM } from "./llm.js";
import { buildReport, esc, priorityOf, renderHtml, renderJson, type ReportInput } from "./report.js";
import { findingId, type Review } from "./review.js";
import type { RightSizingRecommendation, ServiceAnalysisResult, WasteDetectionResult } from "./types/dynamic-analysis.js";

const EC2 = "Amazon Elastic Compute Cloud - Compute";
const service = (serviceName: string, spend: number, hasAnalyzer: boolean): BilledService => ({
  serviceName, awsServiceCode: "x", spend, monthlyCost: spend, usageQuantity: 1, currency: "USD", hasAnalyzer,
});
const inventory: Inventory = {
  start: "2026-10-26", end: "2026-11-25", days: 30, currency: "USD", totalSpend: 1500,
  services: [service(EC2, 1200, true), service("Amazon Kendra", 300, false)],
  byRegion: [{ serviceName: EC2, region: "eu-west-1", spend: 1200 }, { serviceName: "Amazon Kendra", region: "eu-west-1", spend: 300 }],
};
const resize: RightSizingRecommendation = {
  resourceId: "i-0abc", resourceType: "EC2 Instance", currentConfiguration: "m5.2xlarge", recommendedConfiguration: "m5.large",
  estimatedMonthlySavings: 150, confidence: "high", reasoning: "CPU under 5% for 30 days",
  name: "web-1", tags: { team: "payments", Name: "web-1" }, region: "eu-west-1", priceSource: "price-list",
};
const reserve: RightSizingRecommendation = {
  ...resize, recommendedConfiguration: "m5.2xlarge RI (1yr, No Upfront)", estimatedMonthlySavings: 60, commitment: true, priceSource: "legacy-table",
};
const orphan: WasteDetectionResult = {
  resourceId: "vol-1", resourceType: "EBS Volume", wasteType: "orphaned", severity: "medium", estimatedMonthlyCost: 8,
  description: "Unattached for 40 days.", recommendation: "Snapshot and delete.", autoRemediable: false, tags: {}, region: "eu-north-1",
};
const results: ServiceAnalysisResult[] = [{
  serviceName: EC2, analyzed: true, resourceCount: 2, totalMonthlyCost: 1200,
  recommendations: [resize, reserve], wasteDetected: [orphan], metrics: {}, analysisTime: 1,
}];

function input(review: Partial<Review> = {}, extra: Partial<ReportInput> = {}): ReportInput {
  return {
    accountId: "123456789012", profile: "prod", regions: ["eu-west-1", "eu-north-1"], generated: new Date("2026-11-25T12:00:00Z"),
    inventory, results, review: { verdicts: new Map(), notes: [], llm: NO_LLM, ...review }, warnings: ["Access denied: elasticache:DescribeCacheClusters in eu-north-1"],
    ...extra,
  };
}

describe("buildReport", () => {
  it("totals commitments apart and keeps verdicts as labels only", () => {
    const id = findingId(EC2, resize);
    const labelled = buildReport(input({ verdicts: new Map([[id, { verdict: "false_positive", why: "Batch host" }]]) }));
    const plain = buildReport(input());
    expect(labelled.savings).toEqual({ total: 158, waste: 8, rightSizing: 150, commitment: 60, floor: 0 });
    expect(labelled.savings).toEqual(plain.savings);
    expect(labelled.findings.map((f) => f.id)).toEqual(plain.findings.map((f) => f.id));
    expect(labelled.findings.find((f) => f.id === id)?.verdict).toEqual({ verdict: "false_positive", why: "Batch host" });
  });

  it("applies the savings floor to the findings and the totals", () => {
    const data = buildReport(input({}, { minSavings: 10 }));
    expect(data.findings.map((f) => f.resourceType)).toEqual(["EC2 Instance", "EC2 Instance"]);
    expect(data.savings).toMatchObject({ total: 150, waste: 0, commitment: 60, floor: 10 });
    expect(buildReport(input({}, { minSavings: Number.NaN })).findings).toHaveLength(3);
  });

  it("marks which services had an analyzer run", () => {
    expect(buildReport(input()).services.map((s) => [s.serviceName, s.analyzer])).toEqual([[EC2, "ran"], ["Amazon Kendra", "no analyzer"]]);
  });

  it("ranks priority by monthly savings", () => {
    expect([priorityOf(150), priorityOf(20), priorityOf(19.99)]).toEqual(["high", "medium", "low"]);
  });
});

describe("renderHtml", () => {
  const html = renderHtml(buildReport(input({
    verdicts: new Map([[findingId(EC2, resize), { verdict: "confirm", why: "Idle for weeks" }]]),
    notes: [{ serviceName: "Amazon Kendra", why: "Index runs around the clock", spend: 300 }],
    llm: { text: "", status: "ok", provider: "ollama", model: "llama3:8b" },
  })));

  it("is one self-contained page with a strict CSP and the right title", () => {
    expect(html).toContain(`content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'"`);
    expect(html).toContain("<title>aws-finops-agent</title>");
    expect(html).not.toMatch(/<(link|img|iframe)\b|\bsrc=|url\(|@import|https?:\/\//);
  });

  it("keeps every view in the markup unhidden for script-off readers", () => {
    for (const view of ["view-summary", "view-findings", "view-spend"]) expect(html).toMatch(new RegExp(`<div id="${view}">`));
    expect(html).not.toMatch(/<(div|section|article)[^>]*\shidden[\s>]/);
  });

  it("shows the summary facts, cards, bars, and LLM line", () => {
    for (const text of ["123456789012", "prod", "eu-west-1, eu-north-1", "2026-11-25T12:00:00.000Z", "LLM: ollama/llama3:8b responded",
      "$1,500.00", "$158.00/mo", "plus $60.00/mo from commitments", "Spend by service and region", "Top recommendations", "Top waste"]) {
      expect(html).toContain(text);
    }
  });

  it("leads each card with id, name, and tag chips, then the facts and price source", () => {
    const cardHtml = html.slice(html.indexOf(`id="${findingId(EC2, resize)}"`));
    const order = ["Resource id: <code>i-0abc</code>", "Name: <b>web-1</b>", "<b>team</b>=payments", "Service:", "Region:", "Current:", "Recommended:",
      "Savings:", "Confidence:", "Price source: <b>AWS Price List API (live)</b>", "CPU under 5% for 30 days", "LLM verdict: <b>confirm</b>"];
    const positions = order.map((text) => cardHtml.indexOf(text));
    expect(positions.every((p) => p >= 0)).toBe(true);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
    expect(html).toContain("Published list figure (embedded table)");
    expect(html).toContain("No tags");
    const top = html.slice(html.indexOf("Top recommendations"), html.indexOf("Top waste"));
    expect(top).toMatch(/\$60\.00\/mo<\/span> <span class="chip">commitment<\/span>/);
  });

  it("puts unverified notes below the findings and warnings at the top of Spend", () => {
    expect(html.indexOf("Unverified notes")).toBeGreaterThan(html.indexOf('id="findings"'));
    const spend = html.slice(html.indexOf('<div id="view-spend">'));
    expect(spend.indexOf("Access denied")).toBeLessThan(spend.indexOf("<table>"));
    expect(spend).toContain("no analyzer");
    expect(renderHtml(buildReport(input()))).not.toContain("Unverified notes");
  });

  it("escapes account data", () => {
    const hostile = { ...resize, name: '<script>alert(1)</script>', tags: { '"x': "<img onerror=1>" } };
    const page = renderHtml(buildReport(input({}, { results: [{ ...results[0]!, recommendations: [hostile], wasteDetected: [] }] })));
    expect(page).not.toContain("<script>alert(1)</script>");
    expect(page).not.toContain("<img onerror");
    expect(esc(`<a href="x">'&`)).toBe("&lt;a href=&quot;x&quot;&gt;&#39;&amp;");
  });
});

describe("renderJson", () => {
  it("writes the same result with identity, price source, and LLM labels", () => {
    const id = findingId(EC2, resize);
    const data = buildReport(input({ verdicts: new Map([[id, { verdict: "unsure", why: "Needs a look" }]]) }));
    const json = JSON.parse(renderJson(data)) as typeof data;
    expect(json).toEqual(JSON.parse(JSON.stringify(data)));
    expect(json.findings.find((f) => f.id === id)).toMatchObject({
      name: "web-1", tags: { team: "payments" }, region: "eu-west-1", priceSource: "price-list", verdict: { verdict: "unsure" },
    });
    expect(json.llm.line).toBe("LLM: skipped (--no-llm)");
  });
});
