import { CloudWatchClient } from "@aws-sdk/client-cloudwatch";
import { EC2Client } from "@aws-sdk/client-ec2";
import { PricingClient } from "@aws-sdk/client-pricing";
import { describe, expect, it, vi } from "vitest";
import { ScanContext } from "./context.js";
import { globalClient, regionalClient, scanRegion, withScanContext } from "./scan-scope.js";

describe("ScanContext generic getters", () => {
  it("caches regional clients per constructor and drops them on use()", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const first = ctx.regional(EC2Client);
    expect(ctx.regional(EC2Client)).toBe(first);
    expect(ctx.ec2()).toBe(first);
    expect(ctx.regional(CloudWatchClient)).not.toBe(first);

    const destroy = vi.spyOn(first, "destroy");
    ctx.use("eu-north-1");
    expect(destroy).toHaveBeenCalledOnce();
    await expect(ctx.regional(EC2Client).config.region()).resolves.toBe("eu-north-1");
  });

  it("pins global clients to us-east-1 or the given region across use()", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const pricing = ctx.global(PricingClient);
    const spot = ctx.global(EC2Client, "ap-south-1");
    ctx.use("eu-north-1");
    expect(ctx.pricing()).toBe(pricing);
    expect(ctx.global(EC2Client, "ap-south-1")).toBe(spot);
    await expect(pricing.config.region()).resolves.toBe("us-east-1");
    await expect(spot.config.region()).resolves.toBe("ap-south-1");
  });
});

describe("client handles", () => {
  const ec2 = regionalClient(EC2Client);
  const pricing = globalClient(PricingClient);

  it("forward to the clients of the scan they run in", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const send = vi.spyOn(ctx.regional(EC2Client), "send").mockResolvedValue({ Reservations: [] } as never);
    const price = vi.spyOn(ctx.global(PricingClient), "send").mockResolvedValue({ PriceList: [] } as never);

    await withScanContext(ctx, async () => {
      expect(scanRegion()).toBe("eu-west-1");
      await ec2.send({} as never);
      await pricing.send({} as never);
    });

    expect(send).toHaveBeenCalledOnce();
    expect(price).toHaveBeenCalledOnce();
  });

  it("fail outside a scan", () => {
    expect(() => scanRegion()).toThrow(/No ScanContext/);
  });
});
