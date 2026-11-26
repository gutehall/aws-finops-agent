import { describe, expect, it } from "vitest";
import { analyzeServices } from "./analyze.js";
import { ScanContext } from "./aws/context.js";
import { scanRegion } from "./aws/scan-scope.js";
import type { AnalyzerCatalog } from "./services/analyzer-registry.js";
import type { ActiveService, ServiceAnalyzer } from "./types/dynamic-analysis.js";

const EC2 = "Amazon Elastic Compute Cloud - Compute";
const CLOUDFRONT = "Amazon CloudFront";
const RDS = "Amazon Relational Database Service";

function service(serviceName: string, monthlyCost: number): ActiveService {
  return { serviceName, awsServiceCode: "", monthlyCost, usageQuantity: 0, currency: "USD", hasAnalyzer: true };
}

/** An analyzer that records where it ran and fails if the region changes mid-run. */
function analyzer(name: string, runs: string[]): ServiceAnalyzer {
  return {
    serviceName: name,
    version: "test",
    enabled: true,
    priority: 1,
    async analyze(ctx) {
      const region = ctx!.region;
      await new Promise((resolve) => setTimeout(resolve, 5));
      if (scanRegion() !== region) throw new Error("region switched while in flight");
      runs.push(`${name}@${region}`);
      return {
        serviceName: name,
        analyzed: true,
        resourceCount: 1,
        totalMonthlyCost: 0,
        recommendations: [],
        wasteDetected: [
          {
            resourceId: `${name}-1`,
            resourceType: name,
            wasteType: "idle",
            severity: "low",
            estimatedMonthlyCost: 1,
            description: "",
            recommendation: "",
            autoRemediable: false,
          },
        ],
        metrics: {},
        analysisTime: 0,
      };
    },
    detectWaste: () => Promise.resolve([]),
    getRightSizingRecommendations: () => Promise.resolve([]),
  };
}

describe("analyzeServices", () => {
  it("runs global analyzers once and regional analyzers once per region", async () => {
    const runs: string[] = [];
    const catalog: AnalyzerCatalog = {
      analyzers: {
        ec2: { scope: "regional", load: () => Promise.resolve(analyzer("ec2", runs)) },
        rds: { scope: "regional", load: () => Promise.resolve(analyzer("rds", runs)) },
        cloudfront: { scope: "global", load: () => Promise.resolve(analyzer("cloudfront", runs)) },
      },
      services: { EC2: "ec2", RDS: "rds", CloudFront: "cloudfront" },
    };
    const ctx = new ScanContext({ region: "eu-west-1" });

    const results = await analyzeServices(ctx, [service(RDS, 5), service(CLOUDFRONT, 1), service(EC2, 10)], {
      regions: ["eu-west-1", "eu-north-1"],
      concurrency: 2,
      catalog,
    });

    expect(runs.filter((r) => r.startsWith("cloudfront"))).toHaveLength(1);
    expect(runs.filter((r) => !r.startsWith("cloudfront")).sort()).toEqual([
      "ec2@eu-north-1",
      "ec2@eu-west-1",
      "rds@eu-north-1",
      "rds@eu-west-1",
    ]);
    expect(results.map((r) => `${r.serviceName}@${r.region ?? "global"}`)).toEqual([
      "cloudfront@global",
      "ec2@eu-west-1",
      "rds@eu-west-1",
      "ec2@eu-north-1",
      "rds@eu-north-1",
    ]);
    const north = results.find((r) => r.serviceName === "ec2" && r.region === "eu-north-1");
    expect(north?.wasteDetected[0]?.region).toBe("eu-north-1");
    expect(results[0]?.wasteDetected[0]?.region).toBeUndefined();
  });
});
