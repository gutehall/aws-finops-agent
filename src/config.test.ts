import { describe, expect, it } from "vitest";
import { getConfig } from "./config.js";

describe("getConfig", () => {
  it("reads the local table", async () => {
    await expect(getConfig("ENABLE_DYNAMIC_PRICING")).resolves.toBe("true");
    await expect(getConfig("EC2_METRICS_WINDOW_DAYS")).resolves.toBe("30");
  });

  it("returns undefined for any other key", async () => {
    for (const key of ["ECR_STALE_IMAGE_DAYS", "OPTIMIZATION_TABLE_NAME", "toString", ""]) {
      await expect(getConfig(key)).resolves.toBeUndefined();
    }
  });
});
