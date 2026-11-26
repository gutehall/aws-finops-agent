import { describe, expect, it } from "vitest";
import type { BilledService } from "./discovery.js";
import type { LLMClient, LLMResult } from "./llm.js";
import { collectFindings, findingId, MAX_VERDICT_BATCHES, reviewFindings, savingsOf } from "./review.js";
import { summarizeSavings } from "./savings.js";
import type { RightSizingRecommendation, ServiceAnalysisResult, WasteDetectionResult } from "./types/dynamic-analysis.js";

const rec = (id: string, savings: number, extra: Partial<RightSizingRecommendation> = {}): RightSizingRecommendation => ({
  resourceId: id, resourceType: "EC2 Instance", currentConfiguration: "m5.xlarge", recommendedConfiguration: "m5.large",
  estimatedMonthlySavings: savings, confidence: "high", reasoning: "CPU under 5% for 30 days", ...extra,
});
const waste = (id: string, cost: number): WasteDetectionResult => ({
  resourceId: id, resourceType: "EBS Volume", wasteType: "orphaned", severity: "medium", estimatedMonthlyCost: cost,
  description: "Unattached volume", recommendation: "Snapshot and delete", autoRemediable: false,
});
const result = (recommendations: RightSizingRecommendation[], wasteDetected: WasteDetectionResult[] = []): ServiceAnalysisResult => ({
  serviceName: "Amazon Elastic Compute Cloud - Compute", analyzed: true, resourceCount: 1, totalMonthlyCost: 0,
  recommendations, wasteDetected, metrics: {}, analysisTime: 0,
});
const service = (serviceName: string, spend: number, hasAnalyzer = false): BilledService => ({
  serviceName, awsServiceCode: "x", spend, monthlyCost: spend, usageQuantity: 1, currency: "USD", hasAnalyzer,
});

/** A fake LLM: each call gets the next scripted reply; a string is an ok reply body. */
function fakeLlm(replies: (string | LLMResult | ((prompt: string) => string))[], promptChars = 48_000) {
  const prompts: string[] = [];
  const llm = {
    promptChars: (cap: number) => Promise.resolve(Math.min(cap, promptChars)),
    complete: (prompt: string, _system: string, options?: { onStart?: () => void }) => {
      options?.onStart?.();
      prompts.push(prompt);
      const next = replies.shift();
      if (next === undefined) return Promise.resolve<LLMResult>({ text: prompt, status: "fallback", reason: "no more replies" });
      if (typeof next === "function") return Promise.resolve<LLMResult>({ text: next(prompt), status: "ok", provider: "ollama", model: "m" });
      if (typeof next === "string") return Promise.resolve<LLMResult>({ text: next, status: "ok", provider: "ollama", model: "m" });
      return Promise.resolve(next);
    },
  };
  return { llm: llm as unknown as LLMClient, prompts };
}

const idsIn = (prompt: string) => [...prompt.matchAll(/^- (f_[0-9a-f]{12})$/gm)].map((m) => m[1]!);
const answerAll = (verdict: string) => (prompt: string) =>
  JSON.stringify({ verdicts: idsIn(prompt).map((id) => ({ finding_id: id, verdict, why: "looks right" })) });

describe("findingId", () => {
  it("separates a commitment from an on-demand change on the same resource", () => {
    expect(findingId("EC2", rec("i-1", 10))).not.toBe(findingId("EC2", rec("i-1", 10, { commitment: true })));
  });
});

describe("reviewFindings verdicts", () => {
  const results = [result([rec("i-1", 50, { name: "web", tags: { team: "a" }, priceSource: "price-list" }), rec("i-2", 200)], [waste("vol-1", 10)])];
  const services = [service("Amazon Elastic Compute Cloud - Compute", 500, true)];

  it("labels findings by id, highest savings first, without touching findings or savings", async () => {
    const before = JSON.stringify(results);
    const savings = summarizeSavings(results);
    const { llm, prompts } = fakeLlm([answerAll("false_positive")]);
    const review = await reviewFindings(llm, results, services);

    const ordered = collectFindings(results);
    expect(ordered.map(savingsOf)).toEqual([200, 50, 10]);
    expect(idsIn(prompts[0]!)).toEqual(ordered.map((f) => findingId(f.serviceName, f)));
    expect([...review.verdicts.values()].every((v) => v.verdict === "false_positive")).toBe(true);
    expect(review.verdicts.size).toBe(3);
    expect(JSON.stringify(results)).toBe(before);
    expect(review.llm.status).toBe("ok");
    expect(summarizeSavings(results)).toEqual(savings);
  });

  it("puts id, name, tags, price source and reasoning inside the data markers", async () => {
    const { llm, prompts } = fakeLlm([answerAll("confirm")]);
    await reviewFindings(llm, results, services);
    const prompt = prompts[0]!;
    const marker = /<<<DATA_([0-9a-f]{16})>>>/.exec(prompt)![1]!;
    const data = prompt.slice(prompt.indexOf(`\n<<<DATA_${marker}>>>\n`), prompt.lastIndexOf(`<<<END_DATA_${marker}>>>`));
    for (const text of ["Resource id: i-1", "Name: web", '{"team":"a"}', "Price source: price-list", "CPU under 5% for 30 days"]) {
      expect(data).toContain(text);
    }
  });

  it("drops unknown ids, bad verdicts, and empty reasons", async () => {
    const { llm } = fakeLlm([(prompt) => {
      const [first, second] = idsIn(prompt);
      return JSON.stringify({ verdicts: [
        { finding_id: first, verdict: "confirm", why: "ok\nsure" },
        { finding_id: "f_000000000000", verdict: "confirm", why: "invented" },
        { finding_id: second, verdict: "delete it", why: "bad" },
      ] });
    }]);
    const review = await reviewFindings(llm, results, services);
    expect([...review.verdicts.values()]).toEqual([{ verdict: "confirm", why: "ok sure" }]);
  });

  it("retries an empty or non-JSON reply once, then labels nothing", async () => {
    const { llm, prompts } = fakeLlm(["not json", { text: "", status: "invalid", reason: "Ollama returned an empty reply" }]);
    const review = await reviewFindings(llm, results, services);
    expect(prompts).toHaveLength(2);
    expect(review.verdicts.size).toBe(0);
    expect(review.llm.status).toBe("invalid");
  });

  it("does not retry a connection failure and skips the notes call", async () => {
    const { llm, prompts } = fakeLlm([{ text: "p", status: "fallback", reason: "Ollama request failed" }]);
    const review = await reviewFindings(llm, results, [...services, service("Amazon Kendra", 30)]);
    expect(prompts).toHaveLength(1);
    expect(review).toMatchObject({ notes: [], llm: { status: "fallback" } });
    expect(review.verdicts.size).toBe(0);
  });

  it("sends at most five batches", async () => {
    const many = [result(Array.from({ length: 400 }, (_, i) => rec(`i-${i}`, i + 1)))];
    const { llm, prompts } = fakeLlm(Array.from({ length: 10 }, () => answerAll("unsure")), 4_800);
    const review = await reviewFindings(llm, many, services);
    expect(prompts).toHaveLength(MAX_VERDICT_BATCHES);
    expect(idsIn(prompts[0]!)).toHaveLength(2); // 20 per batch scaled to a 10x shorter context
    expect(review.verdicts.size).toBe(10);
  });

  it("makes no call with --no-llm", async () => {
    const { llm, prompts } = fakeLlm([]);
    const review = await reviewFindings(llm, results, services, { noLlm: true });
    expect(prompts).toEqual([]);
    expect(review.llm).toMatchObject({ status: "skipped", reason: "--no-llm" });
  });
});

describe("reviewFindings notes", () => {
  const services = [service("Amazon Kendra", 120), service("AWS Glue", 40), service("Amazon Simple Storage Service", 900, true)];

  it("lists only unanalyzed services with spend and keeps notes for listed services", async () => {
    const { llm, prompts } = fakeLlm([
      answerAll("confirm"),
      JSON.stringify({ notes: [
        { service: "Amazon Kendra", why: "Index runs 24/7", savings: 999 },
        { service: "Amazon Made Up", why: "not listed" },
        { service: "Amazon Simple Storage Service", why: "has an analyzer" },
        { service: "Amazon Kendra", why: "duplicate" },
      ] }),
    ]);
    const review = await reviewFindings(llm, [result([rec("i-1", 5)])], services);
    expect(prompts[1]).toContain("- Amazon Kendra: 120.00 USD");
    expect(prompts[1]).toContain("- AWS Glue: 40.00 USD");
    expect(prompts[1]).not.toContain("Amazon Simple Storage Service");
    expect(review.notes).toEqual([{ serviceName: "Amazon Kendra", why: "Index runs 24/7", spend: 120 }]);
  });

  it("drops notes for services cut from the prompt and notes with dollar amounts", async () => {
    const big = Array.from({ length: 200 }, (_, i) => service(`Service ${i}`, 1000 - i));
    const { llm, prompts } = fakeLlm([JSON.stringify({ notes: [
      { service: "Service 0", why: "Steady spend, check usage" },
      { service: "Service 1", why: "Could save $40 a month" },
      { service: "Service 199", why: "Not in the prompt" },
    ] })], 3_000);
    const review = await reviewFindings(llm, [], big);
    expect(prompts[0]!.length).toBeLessThanOrEqual(3_000);
    expect(prompts[0]).not.toContain("Service 199:");
    expect(review.notes.map((n) => n.serviceName)).toEqual(["Service 0"]);
  });

  it("keeps at most 20 notes", async () => {
    const lots = Array.from({ length: 30 }, (_, i) => service(`Service ${i}`, 30 - i));
    const { llm } = fakeLlm([JSON.stringify({ notes: lots.map((s) => ({ service: s.serviceName, why: "look" })) })]);
    const review = await reviewFindings(llm, [], lots);
    expect(review.notes).toHaveLength(20);
  });
});
