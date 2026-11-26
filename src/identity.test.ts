import { CloudWatchClient } from "@aws-sdk/client-cloudwatch";
import { EC2Client } from "@aws-sdk/client-ec2";
import { PricingClient } from "@aws-sdk/client-pricing";
import { ResourceGroupsTaggingAPIClient } from "@aws-sdk/client-resource-groups-tagging-api";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { EC2Analyzer } from "./analyzers/ec2-analyzer.js";
import { ScanContext } from "./aws/context.js";
import { withScanContext } from "./aws/scan-scope.js";
import { GLOBAL, IdentityIndex, identityIndex, isExcluded, joinIdentity, recordIdentity, tagMap } from "./identity.js";
import type { ServiceAnalysisResult, WasteDetectionResult } from "./types/dynamic-analysis.js";
import { logger } from "./utils/logger.js";

function waste(resourceId: string, region?: string): WasteDetectionResult {
  return {
    resourceId,
    resourceType: "x",
    wasteType: "idle",
    severity: "low",
    estimatedMonthlyCost: 1,
    description: "",
    recommendation: "",
    autoRemediable: false,
    ...(region ? { region } : {}),
  };
}

function result(serviceName: string, findings: WasteDetectionResult[], region?: string): ServiceAnalysisResult {
  return {
    serviceName,
    analyzed: true,
    resourceCount: findings.length,
    totalMonthlyCost: 0,
    recommendations: [],
    wasteDetected: findings,
    metrics: {},
    analysisTime: 0,
    ...(region ? { region } : {}),
  };
}

beforeEach(() => {
  vi.restoreAllMocks();
  vi.spyOn(logger, "warn").mockImplementation(() => undefined);
  vi.spyOn(logger, "error").mockImplementation(() => undefined);
});

describe("IdentityIndex.record", () => {
  it("names a resource from the Name tag, else the name attribute, else not at all", () => {
    const index = new IdentityIndex();
    expect(index.record("eu-west-1", { id: "a", tags: [{ Key: "Name", Value: "web" }], name: "attr" }).name).toBe("web");
    expect(index.record("eu-west-1", { id: "b", tags: [{ Key: "env", Value: "prod" }], name: "attr" }).name).toBe("attr");
    expect(index.record("eu-west-1", { id: "c", tags: [] })).not.toHaveProperty("name");
  });

  it("keeps no tags ({}) apart from unknown tags (undefined)", () => {
    const index = new IdentityIndex();
    expect(index.record("eu-west-1", { id: "none", tags: [] }).tags).toEqual({});
    expect(index.record("eu-west-1", { id: "unknown" })).not.toHaveProperty("tags");
    expect(tagMap(undefined)).toBeUndefined();
    expect(tagMap({})).toEqual({});
    expect(tagMap([{ key: "team", value: "a" }])).toEqual({ team: "a" });
  });

  it("does not forget known tags when the same resource is recorded again without them", () => {
    const index = new IdentityIndex();
    index.record("eu-west-1", { id: "a", tags: [{ Key: "Name", Value: "web" }] });
    expect(index.record("eu-west-1", { id: "a" })).toEqual({ id: "a", region: "eu-west-1", name: "web", tags: { Name: "web" } });
  });
});

describe("isExcluded", () => {
  it("matches only CostOptimization=disabled", () => {
    expect(isExcluded({ CostOptimization: "disabled" })).toBe(true);
    expect(isExcluded({ CostOptimization: "enabled" })).toBe(false);
    expect(isExcluded(undefined)).toBe(false);
  });
});

describe("EC2 identity", () => {
  it("records the region from the availability zone in getAllInstances", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    vi.spyOn(ctx.regional(EC2Client), "send").mockImplementation(((command: object) =>
      Promise.resolve(
        command.constructor.name === "DescribeInstancesCommand"
          ? {
              Reservations: [
                {
                  Instances: [
                    { InstanceId: "i-tagged", InstanceType: "t3.micro", Placement: { AvailabilityZone: "eu-north-1a" }, Tags: [{ Key: "Name", Value: "api" }] },
                    { InstanceId: "i-bare", InstanceType: "t3.micro", Placement: { AvailabilityZone: "eu-north-1b" } },
                  ],
                },
              ],
            }
          : {},
      )) as never);
    vi.spyOn(ctx.regional(CloudWatchClient), "send").mockResolvedValue({ Datapoints: [] } as never);
    vi.spyOn(ctx.global(PricingClient), "send").mockRejectedValue(new Error("offline"));
    vi.spyOn(ctx.global(EC2Client, "eu-north-1"), "send").mockResolvedValue({} as never);

    await withScanContext(ctx, () => new EC2Analyzer().analyze());

    const index = identityIndex(ctx);
    expect(index.get("eu-north-1", "i-tagged")).toEqual({ id: "i-tagged", region: "eu-north-1", name: "api", tags: { Name: "api" } });
    expect(index.get("eu-north-1", "i-bare")).toEqual({ id: "i-bare", region: "eu-north-1", tags: {} });
    expect(index.get("eu-west-1", "i-tagged")).toBeUndefined();

    // The describe fixture's identity reaches the finding at the join.
    const [joined] = await joinIdentity(ctx, [{
      serviceName: "EC2", analyzed: true, resourceCount: 1, totalMonthlyCost: 0, metrics: {}, analysisTime: 0, region: "eu-north-1",
      recommendations: [{ resourceId: "i-tagged", resourceType: "EC2 Instance", currentConfiguration: "t3.micro", recommendedConfiguration: "t3.nano",
        estimatedMonthlySavings: 3, confidence: "high", reasoning: "idle", region: "eu-north-1" }],
      wasteDetected: [],
    }]);
    expect(joined!.recommendations[0]).toMatchObject({ resourceId: "i-tagged", name: "api", tags: { Name: "api" }, region: "eu-north-1" });
  });
});

describe("joinIdentity", () => {
  it("joins by resource id and region: the same id in two regions stays two findings", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    await withScanContext(ctx, () => {
      recordIdentity({ id: "vol-1", tags: [{ Key: "Name", Value: "west" }] });
      recordIdentity({ id: "vol-1", tags: [{ Key: "Name", Value: "north" }], region: "eu-north-1" });
      return Promise.resolve();
    });

    const joined = await joinIdentity(ctx, [
      result("EBS", [waste("vol-1", "eu-west-1")], "eu-west-1"),
      result("EBS", [waste("vol-1", "eu-north-1")], "eu-north-1"),
    ]);

    expect(joined.flatMap((r) => r.wasteDetected).map((w) => [w.region, w.name])).toEqual([
      ["eu-west-1", "west"],
      ["eu-north-1", "north"],
    ]);
  });

  it("gives global findings the recorded region when it is known", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    await withScanContext(ctx, () => {
      recordIdentity({ id: "dist-1", tags: [], region: GLOBAL });
      recordIdentity({ id: "bucket-1", tags: [], region: "eu-central-1" });
      return Promise.resolve();
    });
    const [joined] = await joinIdentity(ctx, [result("Other", [waste("dist-1"), waste("bucket-1")])]);
    expect(joined?.wasteDetected.map((w) => [w.resourceId, w.region, w.tags])).toEqual([
      ["dist-1", undefined, {}],
      ["bucket-1", "eu-central-1", {}],
    ]);
  });

  it("drops resources tagged CostOptimization=disabled even when emitted", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    await withScanContext(ctx, () => {
      recordIdentity({ id: "keep", tags: [{ Key: "CostOptimization", Value: "enabled" }] });
      recordIdentity({ id: "skip-a", tags: [{ Key: "Team", Value: "data" }, { Key: "CostOptimization", Value: "disabled" }] });
      recordIdentity({ id: "skip-b", tags: [{ Key: "CostOptimization", Value: "disabled" }] });
      return Promise.resolve();
    });
    const [joined] = await joinIdentity(ctx, [
      result("EBS", [waste("keep"), waste("skip-a"), waste("skip-b")], "eu-west-1"),
    ]);
    expect(joined?.wasteDetected.map((w) => w.resourceId)).toEqual(["keep"]);
  });

  it("fills misses from one GetResources pagination per service and region, matching the ARN suffix only", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const west = vi.spyOn(ctx.global(ResourceGroupsTaggingAPIClient, "eu-west-1"), "send").mockImplementation(((command: { input: { PaginationToken?: string } }) =>
      Promise.resolve(
        command.input.PaginationToken
          ? { ResourceTagMappingList: [{ ResourceARN: "arn:aws:elasticache:eu-west-1:1:cluster:c1", Tags: [{ Key: "Name", Value: "cache" }] }] }
          : {
              PaginationToken: "p2",
              ResourceTagMappingList: [
                { ResourceARN: "arn:aws:elasticache:eu-west-1:1:cluster:c10", Tags: [{ Key: "Name", Value: "wrong" }] },
                { ResourceARN: "arn:aws:elasticache:eu-west-1:1:cluster:c2", Tags: [{ Key: "CostOptimization", Value: "disabled" }] },
              ],
            },
      )) as never);
    const north = vi.spyOn(ctx.global(ResourceGroupsTaggingAPIClient, "eu-north-1"), "send").mockResolvedValue({ ResourceTagMappingList: [] } as never);

    const joined = await joinIdentity(ctx, [
      result("ElastiCache", [waste("c1"), waste("c2"), waste("c3")], "eu-west-1"),
      result("ElastiCache", [waste("c1", "eu-north-1")], "eu-north-1"),
    ]);

    expect(west).toHaveBeenCalledTimes(2); // one pagination: two pages
    expect(north).toHaveBeenCalledTimes(1);
    const [westResult, northResult] = joined;
    expect(westResult?.wasteDetected.map((w) => [w.resourceId, w.name, w.tags])).toEqual([
      ["c1", "cache", { Name: "cache" }],
      ["c3", undefined, undefined],
    ]);
    expect(northResult?.wasteDetected.map((w) => [w.resourceId, w.tags])).toEqual([["c1", undefined]]);
  });
});


describe("IdentityIndex regressions", () => {
  it("keeps exclusion tags when a later record sees no tags", async () => {
    const { IdentityIndex } = await import("./identity.js");
    const index = new IdentityIndex();
    index.record("eu-west-1", { id: "fn-1", tags: { CostOptimization: "disabled" } });
    index.record("eu-west-1", { id: "fn-1", tags: {} });
    expect(index.get("eu-west-1", "fn-1")?.tags).toEqual({ CostOptimization: "disabled" });
  });

  it("does not guess a region for a global finding whose id is in two regions", async () => {
    const { IdentityIndex } = await import("./identity.js");
    const index = new IdentityIndex();
    index.record("eu-west-1", { id: "shared", tags: { Name: "a" } });
    index.record("eu-north-1", { id: "shared", tags: { Name: "b" } });
    expect(index.find("shared")).toBeUndefined();
    index.record("us-west-2", { id: "only", tags: {} });
    expect(index.find("only")?.region).toBe("us-west-2");
  });
});
