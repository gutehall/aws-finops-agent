import { describe, expect, it, vi } from "vitest";
import { ScanContext } from "../aws/context.js";
import { currentScanContext } from "../aws/scan-scope.js";
import type { ActiveService, ServiceAnalysisResult, ServiceAnalyzer } from "../types/dynamic-analysis.js";
import { logger } from "../utils/logger.js";
import {
  AnalyzerRegistry,
  assembleFindings,
  BUILT_IN_ANALYZERS,
  runPool,
  type AnalyzerCatalog,
  type AnalyzerScope,
} from "./analyzer-registry.js";

const EC2 = "Amazon Elastic Compute Cloud - Compute";
const S3 = "Amazon Simple Storage Service";
const SQS = "Amazon Simple Queue Service";
const EFS = "Amazon Elastic File System";
const FSX = "Amazon FSx";
const CLOUDFRONT = "Amazon CloudFront";

function service(serviceName: string, monthlyCost: number): ActiveService {
  return { serviceName, awsServiceCode: "", monthlyCost, usageQuantity: 0, currency: "USD", hasAnalyzer: true };
}

function result(serviceName: string): ServiceAnalysisResult {
  return {
    serviceName,
    analyzed: true,
    resourceCount: 0,
    totalMonthlyCost: 0,
    recommendations: [],
    wasteDetected: [],
    metrics: {},
    analysisTime: 0,
  };
}

function fakeAnalyzer(serviceName: string, analyze: () => Promise<ServiceAnalysisResult>): ServiceAnalyzer {
  return {
    serviceName,
    version: "test",
    enabled: true,
    priority: 1,
    analyze,
    detectWaste: () => Promise.resolve([]),
    getRightSizingRecommendations: () => Promise.resolve([]),
  };
}

/** The built-in service → analyzer wiring with every loader replaced by a fake. */
function fakeCatalog(
  analyze: (id: string) => Promise<ServiceAnalysisResult> = (id) => Promise.resolve(result(id)),
  scopes: Record<string, AnalyzerScope> = {},
): { catalog: AnalyzerCatalog; loads: string[] } {
  const loads: string[] = [];
  const analyzers: AnalyzerCatalog["analyzers"] = {};
  for (const [id, entry] of Object.entries(BUILT_IN_ANALYZERS.analyzers)) {
    analyzers[id] = {
      scope: scopes[id] ?? entry.scope,
      load: () => {
        loads.push(id);
        return Promise.resolve(fakeAnalyzer(id, () => analyze(id)));
      },
    };
  }
  return { catalog: { analyzers, services: BUILT_IN_ANALYZERS.services }, loads };
}

describe("AnalyzerRegistry registration", () => {
  it("loads analyzers only for mapped services with a wired analyzer", async () => {
    const { catalog, loads } = fakeCatalog();
    const registry = new AnalyzerRegistry({}, catalog);
    await registry.registerAnalyzersForServices([
      EC2,
      "Amazon DynamoDB",
      "AWS Secrets Manager",
      "Amazon Athena",
      "Amazon Simple Notification Service",
      "Some Unmapped Service",
      "Tax",
    ]);

    expect(loads).toEqual(["ec2"]);
    expect(registry.hasAnalyzer(EC2)).toBe(true);
    for (const dropped of ["Amazon DynamoDB", "AWS Secrets Manager", "Amazon Athena", "Amazon Simple Notification Service"]) {
      expect(registry.hasAnalyzer(dropped)).toBe(false);
    }
  });

  it("does not wire DynamoDB, Secrets Manager, Athena or SNS", () => {
    for (const name of ["DynamoDB", "Secrets Manager", "Athena", "SNS"]) {
      expect(BUILT_IN_ANALYZERS.services[name]).toBeUndefined();
    }
    for (const id of Object.values(BUILT_IN_ANALYZERS.services)) {
      expect(BUILT_IN_ANALYZERS.analyzers[id]).toBeDefined();
    }
  });

  it("loads one analyzer for services that share it", async () => {
    const { catalog, loads } = fakeCatalog();
    const registry = new AnalyzerRegistry({}, catalog);
    await registry.registerAnalyzersForServices([EFS, FSX]);
    expect(loads).toEqual(["storage"]);
  });

  it("reports services without an analyzer as not analyzed", async () => {
    const registry = new AnalyzerRegistry({}, fakeCatalog().catalog);
    const ctx = new ScanContext({ region: "eu-west-1" });
    const out = await registry.analyzeService(ctx, service("Amazon DynamoDB", 5));
    expect(out).toMatchObject({ analyzed: false, error: "No analyzer available for this service" });
  });

  it("builds every built-in analyzer without a scan in progress", async () => {
    const registry = new AnalyzerRegistry();
    await registry.registerAnalyzersForServices([]);
    for (const [id, entry] of Object.entries(BUILT_IN_ANALYZERS.analyzers)) {
      const analyzer = await entry.load();
      expect(analyzer.enabled, id).toBe(true);
    }
  });
});

describe("AnalyzerRegistry.analyzeAllServices", () => {
  it("starts the highest spend first and runs a shared analyzer once", async () => {
    const started: string[] = [];
    const { catalog } = fakeCatalog((id) => {
      started.push(id);
      return Promise.resolve(result(id));
    });
    const registry = new AnalyzerRegistry({}, catalog);
    const services = [service(S3, 10), service(EFS, 5), service(EC2, 300), service(SQS, 40), service(FSX, 50)];
    await registry.registerAnalyzersForServices(services.map((s) => s.serviceName));

    const ctx = new ScanContext({ region: "eu-west-1" });
    await registry.analyzeAllServices(ctx, services, { concurrency: 1 });

    expect(started).toEqual(["ec2", "storage", "messaging", "s3"]);
  });

  it("never has more than `concurrency` analyzers in flight", async () => {
    let inFlight = 0;
    let peak = 0;
    const { catalog } = fakeCatalog(async (id) => {
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 5));
      inFlight--;
      return result(id);
    });
    const registry = new AnalyzerRegistry({}, catalog);
    const names = [EC2, S3, SQS, EFS, CLOUDFRONT, "Amazon Relational Database Service", "AWS Lambda", "Amazon Redshift"];
    const services = names.map((name, i) => service(name, 100 - i));
    await registry.registerAnalyzersForServices(names);

    const ctx = new ScanContext({ region: "eu-west-1" });
    const results = await registry.analyzeAllServices(ctx, services, { concurrency: 3 });

    expect(results).toHaveLength(names.length);
    expect(peak).toBe(3);
  });

  it("runs analyzers inside the scan context and keeps going after a failure", async () => {
    const logged = vi.spyOn(logger, "error").mockImplementation(() => undefined);
    const seen: string[] = [];
    const { catalog } = fakeCatalog((id) => {
      if (id === "s3") return Promise.reject(new Error("boom"));
      seen.push(currentScanContext().region);
      return Promise.resolve(result(id));
    });
    const registry = new AnalyzerRegistry({}, catalog);
    await registry.registerAnalyzersForServices([EC2, S3]);

    const ctx = new ScanContext({ region: "eu-north-1" });
    const results = await registry.analyzeAllServices(ctx, [service(EC2, 2), service(S3, 1)]);

    expect(seen).toEqual(["eu-north-1"]);
    expect(results.map((r) => [r.serviceName, r.analyzed, r.error])).toEqual([
      ["ec2", true, undefined],
      [S3, false, "boom"],
    ]);
    expect(logged).toHaveBeenCalledOnce();
    logged.mockRestore();
  });
});

describe("runPool", () => {
  it("keeps result order", async () => {
    const task = vi.fn((n: number) => new Promise<number>((resolve) => setTimeout(() => resolve(n * 2), 5 - n)));
    await expect(runPool([1, 2, 3, 4], 2, task)).resolves.toEqual([2, 4, 6, 8]);
    expect(task).toHaveBeenCalledTimes(4);
  });
});

describe("assembleFindings", () => {
  const rec = (resourceId: string, estimatedMonthlySavings: number, priceSource?: "price-list" | "legacy-table") => ({
    resourceId,
    resourceType: "x",
    currentConfiguration: "",
    recommendedConfiguration: "",
    estimatedMonthlySavings,
    confidence: "medium" as const,
    reasoning: "",
    priceSource,
  });
  const waste = (resourceId: string, estimatedMonthlyCost: number) => ({
    resourceId,
    resourceType: "x",
    wasteType: "idle" as const,
    severity: "low" as const,
    estimatedMonthlyCost,
    description: "",
    recommendation: "",
    autoRemediable: false,
  });

  it("omits recommendations without savings and keeps waste findings", () => {
    const out = assembleFindings({
      ...result("svc"),
      recommendations: [rec("saves", 5, "price-list"), rec("unpriced", 0, "legacy-table"), rec("costs-more", -3)],
      wasteDetected: [waste("unpriced", 0)],
    });
    expect(out.recommendations.map((r) => [r.resourceId, r.priceSource])).toEqual([["saves", "price-list"]]);
    expect(out.wasteDetected).toEqual([expect.objectContaining({ resourceId: "unpriced", estimatedMonthlyCost: 0, priceSource: undefined })]);
  });

  it("marks priced findings of embedded-pricing analyzers as legacy-table", () => {
    const out = assembleFindings(
      { ...result("svc"), recommendations: [rec("r", 5)], wasteDetected: [waste("w", 2)] },
      "embedded",
    );
    expect(out.recommendations[0]?.priceSource).toBe("legacy-table");
    expect(out.wasteDetected[0]?.priceSource).toBe("legacy-table");
  });

  it("is applied to every analyzer result", async () => {
    const { catalog } = fakeCatalog((id) =>
      Promise.resolve({ ...result(id), recommendations: [rec("zero", 0), rec("five", 5)] }),
    );
    const registry = new AnalyzerRegistry({}, catalog);
    await registry.registerAnalyzersForServices([EC2]);
    const out = await registry.analyzeService(new ScanContext({ region: "eu-west-1" }), service(EC2, 1));
    expect(out.recommendations.map((r) => r.resourceId)).toEqual(["five"]);
  });
});

describe("Cost Explorer service names", () => {
  it.each(["EC2 - Other", "Amazon Elastic Load Balancing", "AmazonCloudWatch", "Amazon EC2 Container Registry (ECR)"])(
    "maps %s to an analyzer",
    async (name) => {
      const { hasAnalyzerForService } = await import("../types/dynamic-analysis.js");
      expect(hasAnalyzerForService(name)).toBe(true);
    },
  );
});
