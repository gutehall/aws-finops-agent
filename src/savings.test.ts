import { describe, expect, it } from "vitest";
import { summarizeSavings } from "./savings.js";
import type { RightSizingRecommendation, ServiceAnalysisResult, WasteDetectionResult } from "./types/dynamic-analysis.js";

const rec = (savings: number, commitment?: boolean): RightSizingRecommendation => ({
  resourceId: "i-1", resourceType: "EC2 Instance", currentConfiguration: "m5.xlarge",
  recommendedConfiguration: "m5.large", estimatedMonthlySavings: savings, confidence: "high", reasoning: "", commitment,
});
const waste = (cost: number): WasteDetectionResult => ({
  resourceId: "vol-1", resourceType: "EBS Volume", wasteType: "orphaned", severity: "medium",
  estimatedMonthlyCost: cost, description: "", recommendation: "", autoRemediable: false,
});
const result = (recommendations: RightSizingRecommendation[], wasteDetected: WasteDetectionResult[]): ServiceAnalysisResult => ({
  serviceName: "EC2", analyzed: true, resourceCount: 1, totalMonthlyCost: 0, recommendations, wasteDetected, metrics: {}, analysisTime: 0,
});

describe("summarizeSavings", () => {
  it("keeps commitment savings out of waste and right-sizing", () => {
    expect(summarizeSavings([result([rec(10), rec(40, true)], [waste(5)]), result([rec(2)], [waste(1)])])).toEqual({
      waste: 6,
      rightSizing: 12,
      commitment: 40,
    });
  });
});
