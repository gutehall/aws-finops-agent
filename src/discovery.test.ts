import { GetCostAndUsageCommand, type GetCostAndUsageCommandInput } from "@aws-sdk/client-cost-explorer";
import { describe, expect, it, vi } from "vitest";
import { ScanContext } from "./aws/context.js";
import { discoverServices } from "./discovery.js";

type Page = { groups: [string[], string, string?][][]; next?: string };

function group([keys, cost, usage = "1"]: [string[], string, string?]) {
  return { Keys: keys, Metrics: { BlendedCost: { Amount: cost, Unit: "USD" }, UsageQuantity: { Amount: usage, Unit: "N/A" } } };
}

/** Fake Cost Explorer: pages keyed by GroupBy length (1 = SERVICE, 2 = SERVICE+REGION), then by token. */
function fakeContext(pages: Record<number, Record<string, Page>>) {
  const ctx = new ScanContext({ region: "eu-west-1" });
  const inputs: GetCostAndUsageCommandInput[] = [];
  const send = vi.fn((command: GetCostAndUsageCommand) => {
    const input = command.input;
    inputs.push(input);
    const page = pages[input.GroupBy?.length ?? 0]?.[input.NextPageToken ?? ""];
    if (!page) throw new Error(`unexpected page ${input.NextPageToken}`);
    return Promise.resolve({
      ResultsByTime: page.groups.map((groups) => ({ Groups: groups.map(group) })),
      NextPageToken: page.next,
    });
  });
  vi.spyOn(ctx.costExplorer(), "send").mockImplementation(send as never);
  return { ctx, inputs };
}

describe("discoverServices", () => {
  it("sums every bucket on every page, drops zero spend, and sorts by spend", async () => {
    const { ctx, inputs } = fakeContext({
      1: {
        "": {
          groups: [
            [[["Amazon Elastic Compute Cloud - Compute"], "10"], [["Amazon Simple Storage Service"], "4"]],
            [[["Amazon Elastic Compute Cloud - Compute"], "5"], [["Tax"], "0"]],
          ],
          next: "p2",
        },
        p2: { groups: [[[["Amazon Simple Storage Service"], "20"], [["Some New Service"], "1.5"]]] },
      },
      2: {
        "": {
          groups: [[[["Amazon Simple Storage Service", "eu-west-1"], "24"], [["Amazon Elastic Compute Cloud - Compute", "eu-north-1"], "15"]]],
          next: "r2",
        },
        r2: { groups: [[[["Some New Service", ""], "1.5"], [["Tax", "eu-west-1"], "0"]]] },
      },
    });

    const inv = await discoverServices(ctx, 60, new Date("2026-11-25T12:00:00Z"));

    expect(inv.start).toBe("2026-09-26");
    expect(inv.end).toBe("2026-11-25");
    expect(inv.services.map((s) => [s.serviceName, s.spend])).toEqual([
      ["Amazon Simple Storage Service", 24],
      ["Amazon Elastic Compute Cloud - Compute", 15],
      ["Some New Service", 1.5],
    ]);
    expect(inv.totalSpend).toBe(40.5);
    expect(inv.services[0]).toMatchObject({ awsServiceCode: "s3", hasAnalyzer: true, monthlyCost: 12 });
    expect(inv.services[2]).toMatchObject({ awsServiceCode: "unknown", hasAnalyzer: false });
    expect(inv.byRegion).toEqual([
      { serviceName: "Amazon Simple Storage Service", region: "eu-west-1", spend: 24 },
      { serviceName: "Amazon Elastic Compute Cloud - Compute", region: "eu-north-1", spend: 15 },
      { serviceName: "Some New Service", region: "global", spend: 1.5 },
    ]);

    const first = inputs[0]!;
    expect(first.Granularity).toBe("MONTHLY");
    expect(first.Metrics).toEqual(["BlendedCost", "UsageQuantity"]);
    expect(inputs.filter((i) => i.NextPageToken)).toHaveLength(2);
    await expect(ctx.costExplorer().config.region()).resolves.toBe("us-east-1");
  });

  it("rejects a non-positive window", async () => {
    const { ctx } = fakeContext({});
    await expect(discoverServices(ctx, 0)).rejects.toThrow(/days/);
  });
});
