import { CloudWatchClient } from "@aws-sdk/client-cloudwatch";
import { ElastiCacheClient } from "@aws-sdk/client-elasticache";
import { PricingClient } from "@aws-sdk/client-pricing";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ScanContext } from "../aws/context.js";
import { clearPriceCache } from "../services/aws-pricing-service.js";
import { AnalyzerRegistry, BUILT_IN_ANALYZERS } from "../services/analyzer-registry.js";
import { logger } from "../utils/logger.js";

/** One idle Redis cluster (no metrics) on cache.r6g.large. */
function account(price: () => Promise<unknown>): ScanContext {
  const ctx = new ScanContext({ region: "eu-west-1" });
  vi.spyOn(ctx.regional(ElastiCacheClient), "send").mockImplementation(((command: object) =>
    Promise.resolve(
      command.constructor.name === "DescribeCacheClustersCommand"
        ? { CacheClusters: [{ CacheClusterId: "c1", CacheNodeType: "cache.r6g.large", NumCacheNodes: 1, Engine: "redis", EngineVersion: "6.2" }] }
        : { ReplicationGroups: [] },
    )) as never);
  vi.spyOn(ctx.regional(CloudWatchClient), "send").mockResolvedValue({ Datapoints: [] } as never);
  vi.spyOn(ctx.global(PricingClient), "send").mockImplementation(price as never);
  return ctx;
}

async function scan(ctx: ScanContext) {
  const registry = new AnalyzerRegistry({}, BUILT_IN_ANALYZERS);
  await registry.registerAnalyzersForServices(["Amazon ElastiCache"]);
  return registry.analyzeService(ctx, {
    serviceName: "Amazon ElastiCache",
    awsServiceCode: "",
    monthlyCost: 100,
    usageQuantity: 0,
    currency: "USD",
    hasAnalyzer: true,
  });
}

describe("ElastiCache pricing source", () => {
  beforeEach(() => {
    clearPriceCache();
    vi.restoreAllMocks();
    vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    vi.spyOn(logger, "error").mockImplementation(() => undefined);
  });

  it("marks a Price List price as price-list", async () => {
    const price = JSON.stringify({
      terms: { OnDemand: { t: { priceDimensions: { d: { pricePerUnit: { USD: "0.2" } } } } } },
    });
    const result = await scan(account(() => Promise.resolve({ PriceList: [price] })));
    expect(result.wasteDetected).toEqual([
      expect.objectContaining({ resourceId: "c1", estimatedMonthlyCost: 0.2 * 730, priceSource: "price-list" }),
    ]);
  });

  it("falls back to the analyzer's embedded table as legacy-table when the Price List call fails", async () => {
    const result = await scan(account(() => Promise.reject(new Error("AccessDenied"))));
    expect(result.wasteDetected).toEqual([
      expect.objectContaining({ resourceId: "c1", estimatedMonthlyCost: 72, priceSource: "legacy-table" }),
    ]);
  });
});
