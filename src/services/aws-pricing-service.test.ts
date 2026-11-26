import { EC2Client } from "@aws-sdk/client-ec2";
import { PricingClient } from "@aws-sdk/client-pricing";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { ScanContext } from "../aws/context.js";
import { withScanContext } from "../aws/scan-scope.js";
import { logger } from "../utils/logger.js";
import { AWSPricingService, clearPriceCache } from "./aws-pricing-service.js";

/** A Price List product with one on-demand hourly dimension. */
function product(usdPerHour: string): string {
  return JSON.stringify({
    terms: { OnDemand: { t1: { priceDimensions: { d1: { pricePerUnit: { USD: usdPerHour } } } } } },
  });
}

describe("AWSPricingService", () => {
  beforeEach(() => {
    clearPriceCache();
    vi.restoreAllMocks();
    vi.spyOn(logger, "warn").mockImplementation(() => undefined);
    vi.spyOn(logger, "error").mockImplementation(() => undefined);
  });

  it("returns a live price as price-list and serves repeats from the cache", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const send = vi.spyOn(ctx.global(PricingClient), "send").mockResolvedValue({ PriceList: [product("0.1")] } as never);
    const pricing = new AWSPricingService();

    const [first, second] = await withScanContext(ctx, async () => [
      await pricing.quoteOnDemandPrice("AmazonEC2", "m5.large", "eu-west-1"),
      await pricing.quoteOnDemandPrice("AmazonEC2", "m5.large", "eu-west-1"),
    ]);

    expect(first).toEqual({ price: 0.1 * 730, source: "price-list" });
    expect(second).toEqual(first);
    expect(send).toHaveBeenCalledOnce();
  });

  it("caches per full query", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const send = vi.spyOn(ctx.global(PricingClient), "send").mockResolvedValue({ PriceList: [product("0.1")] } as never);
    const pricing = new AWSPricingService();

    await withScanContext(ctx, async () => {
      await pricing.getOnDemandPrice("AmazonEC2", "m5.large", "eu-west-1");
      await pricing.getOnDemandPrice("AmazonEC2", "m5.large", "eu-north-1");
      await pricing.getOnDemandPrice("AmazonEC2", "m5.xlarge", "eu-west-1");
    });

    expect(send).toHaveBeenCalledTimes(3);
  });

  it("falls back to the embedded table as legacy-table when the Price List call fails", async () => {
    const ctx = new ScanContext({ region: "us-east-1" });
    const send = vi.spyOn(ctx.global(PricingClient), "send").mockRejectedValue(new Error("throttled"));
    const pricing = new AWSPricingService();

    const quotes = await withScanContext(ctx, async () => [
      await pricing.quoteOnDemandPrice("AmazonEC2", "t3.micro", "us-east-1"),
      await pricing.quoteOnDemandPrice("AmazonEC2", "t3.micro", "us-east-1"),
    ]);

    expect(quotes[0]).toEqual({ price: 7.592, source: "legacy-table" });
    expect(quotes[1]).toEqual(quotes[0]);
    expect(send).toHaveBeenCalledOnce();
  });

  it("fails an unresolvable price once and does not retry it", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const send = vi.spyOn(ctx.global(PricingClient), "send").mockResolvedValue({ PriceList: [] } as never);
    const pricing = new AWSPricingService();

    await withScanContext(ctx, async () => {
      await expect(pricing.getOnDemandPrice("AmazonES", "r6g.large.search", "eu-west-1")).rejects.toThrow(/Unable to determine pricing/);
      await expect(pricing.getOnDemandPrice("AmazonES", "r6g.large.search", "eu-west-1")).rejects.toThrow(/Unable to determine pricing/);
    });

    expect(send).toHaveBeenCalledOnce();
  });

  it("prices spot from DescribeSpotPriceHistory and caches it", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const send = vi.spyOn(ctx.regional(EC2Client), "send").mockResolvedValue({
      SpotPriceHistory: [{ SpotPrice: "0.02" }, { SpotPrice: "0.04" }],
    } as never);
    const pricing = new AWSPricingService();

    const quotes = await withScanContext(ctx, async () => [
      await pricing.quoteSpotPrice("m5.large", "eu-west-1"),
      await pricing.quoteSpotPrice("m5.large", "eu-west-1"),
    ]);

    expect(quotes[0]?.source).toBe("price-list");
    expect(quotes[0]?.price).toBeCloseTo(0.03 * 730);
    expect(send).toHaveBeenCalledOnce();
  });
});
