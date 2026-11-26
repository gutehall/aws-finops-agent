import { describe, expect, it, vi } from "vitest";
import type { Inventory } from "./discovery.js";
import { LLMClient } from "./llm.js";
import { buildReport } from "./report.js";
import { reviewFindings } from "./review.js";
import type { ServiceAnalysisResult } from "./types/dynamic-analysis.js";

/** The real client and review against a mocked fetch: the savings never depend on the model. */
const EC2 = "Amazon Elastic Compute Cloud - Compute";
const inventory: Inventory = {
  start: "2026-10-26", end: "2026-11-25", days: 30, currency: "USD", totalSpend: 900,
  services: [
    { serviceName: EC2, awsServiceCode: "ec2", spend: 800, monthlyCost: 800, usageQuantity: 1, currency: "USD", hasAnalyzer: true },
    { serviceName: "Amazon Kendra", awsServiceCode: "unknown", spend: 100, monthlyCost: 100, usageQuantity: 1, currency: "USD", hasAnalyzer: false },
  ],
  byRegion: [],
};
const results: ServiceAnalysisResult[] = [{
  serviceName: EC2, analyzed: true, resourceCount: 2, totalMonthlyCost: 800, metrics: {}, analysisTime: 1,
  recommendations: [{
    resourceId: "i-1", resourceType: "EC2 Instance", currentConfiguration: "m5.xlarge", recommendedConfiguration: "m5.large",
    estimatedMonthlySavings: 70, confidence: "high", reasoning: "CPU under 5%", region: "eu-west-1", priceSource: "price-list",
  }],
  wasteDetected: [{
    resourceId: "vol-1", resourceType: "EBS Volume", wasteType: "orphaned", severity: "low", estimatedMonthlyCost: 4,
    description: "Unattached", recommendation: "Delete", autoRemediable: false, region: "eu-west-1",
  }],
}];

async function reportWith(llm: LLMClient, noLlm = false) {
  const review = await reviewFindings(llm, results, inventory.services, { noLlm });
  return { review, data: buildReport({ accountId: "123456789012", regions: ["eu-west-1"], inventory, results, review }) };
}

function fetchFrom(handler: (url: string) => Response | Promise<Response>) {
  return vi.fn((input: string) => Promise.resolve(handler(input))) as unknown as typeof fetch;
}

describe("LLM fallback", () => {
  it("shows unchanged savings when no model answers", async () => {
    const refused = vi.fn(() => Promise.reject(new TypeError("fetch failed"))) as unknown as typeof fetch;
    const absent = await reportWith(new LLMClient({}, refused));
    const baseline = await reportWith(new LLMClient({}, refused), true);

    expect(absent.review.llm).toMatchObject({ status: "skipped" });
    expect(absent.review.verdicts.size).toBe(0);
    expect(absent.data.savings).toEqual(baseline.data.savings);
    expect(absent.data.savings.total).toBe(74);
    expect(absent.data.findings.map((f) => f.id)).toEqual(baseline.data.findings.map((f) => f.id));
  });

  it("shows unchanged savings and no labels when the model returns a non-JSON body", async () => {
    const calls: string[] = [];
    const llm = new LLMClient({ OLLAMA_HOST: "http://ollama:11434" }, fetchFrom((url) => {
      calls.push(url);
      if (url.endsWith("/api/show")) return Response.json({});
      return Response.json({ message: { content: "Sure! Both findings look right to me." } });
    }));
    const garbled = await reportWith(llm);
    const baseline = await reportWith(llm, true);

    expect(calls.filter((u) => u.endsWith("/api/chat"))).toHaveLength(2); // one batch, retried once, no notes call
    expect(garbled.review.llm).toMatchObject({ status: "invalid", reason: "model reply was not JSON" });
    expect(garbled.review.verdicts.size).toBe(0);
    expect(garbled.review.notes).toEqual([]);
    expect(garbled.data.savings).toEqual(baseline.data.savings);
    expect(garbled.data.findings.every((f) => f.verdict === undefined)).toBe(true);
  });

  it("labels but never re-prices when the model answers", async () => {
    const llm = new LLMClient({ OLLAMA_HOST: "http://ollama:11434" }, fetchFrom((url) => {
      if (url.endsWith("/api/show")) return Response.json({});
      return Response.json({ message: { content: JSON.stringify({ verdicts: [], notes: [] }) } });
    }));
    const answered = await reportWith(llm);
    const baseline = await reportWith(llm, true);
    expect(answered.review.llm.status).toBe("ok");
    expect(answered.data.savings).toEqual(baseline.data.savings);
  });
});
