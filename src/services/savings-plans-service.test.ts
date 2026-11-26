import { SavingsplansClient } from "@aws-sdk/client-savingsplans";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ScanContext } from "../aws/context.js";
import { withScanContext } from "../aws/scan-scope.js";
import { logger } from "../utils/logger.js";
import { SavingsPlansService } from "./savings-plans-service.js";

function denied(): Error {
  return Object.assign(new Error("User is not authorized to perform: savingsplans:DescribeSavingsPlans"), {
    name: "AccessDeniedException",
  });
}

describe("SavingsPlansService", () => {
  afterEach(() => vi.restoreAllMocks());

  it("treats AccessDenied as no coverage without warning", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const send = vi.spyOn(ctx.global(SavingsplansClient), "send").mockRejectedValue(denied());
    const warn = vi.spyOn(logger, "warn");

    const coverage = await withScanContext(ctx, () =>
      new SavingsPlansService().getCoverageForInstance("m5.large", "eu-west-1"),
    );

    expect(send).toHaveBeenCalledOnce();
    expect(coverage).toEqual({ coveragePercent: 0, coveredBy: "" });
    expect(warn).not.toHaveBeenCalled();
  });

  it("reports coverage from a matching Compute plan", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    vi.spyOn(ctx.global(SavingsplansClient), "send").mockResolvedValue({
      savingsPlans: [{ savingsPlanType: "Compute", savingsPlanId: "sp-1" }],
    } as never);

    const coverage = await withScanContext(ctx, () =>
      new SavingsPlansService().getCoverageForInstance("m5.large", "eu-west-1"),
    );

    expect(coverage).toEqual({ coveragePercent: 100, coveredBy: "Compute SP (sp-1)" });
  });
});
