import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const providers = vi.hoisted(() => ({
  fromIni: vi.fn((init: { profile: string }) => () =>
    Promise.resolve({ accessKeyId: `ini-${init.profile}`, secretAccessKey: "s" })),
  fromNodeProviderChain: vi.fn(() => () =>
    Promise.resolve({ accessKeyId: "chain", secretAccessKey: "s" })),
}));
vi.mock("@aws-sdk/credential-providers", () => providers);

const { ScanContext, defaultRegions } = await import("./context.js");

describe("ScanContext credentials", () => {
  beforeEach(() => vi.clearAllMocks());

  it("uses fromIni for a named profile and passes it to every client", async () => {
    const ctx = new ScanContext({ profile: "prod", region: "eu-west-1" });
    const [init] = providers.fromIni.mock.calls[0] as unknown as [Record<string, unknown>];
    expect(init.profile).toBe("prod");
    expect(init.mfaCodeProvider).toBeTypeOf("function");
    expect(providers.fromNodeProviderChain).not.toHaveBeenCalled();
    for (const client of [ctx.ec2(), ctx.costExplorer(), ctx.s3()]) {
      await expect(client.config.credentials()).resolves.toMatchObject({ accessKeyId: "ini-prod" });
    }
  });

  it("resolves profile credentials once across clients (single MFA prompt)", async () => {
    const inner = vi.fn(() => Promise.resolve({ accessKeyId: "k", secretAccessKey: "s" }));
    providers.fromIni.mockReturnValueOnce(inner);
    const ctx = new ScanContext({ profile: "prod", region: "eu-west-1" });
    await Promise.all([ctx.ec2().config.credentials(), ctx.costExplorer().config.credentials()]);
    expect(inner).toHaveBeenCalledTimes(1);
  });

  it("uses the default chain without a profile", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    expect(providers.fromIni).not.toHaveBeenCalled();
    await expect(ctx.cloudwatch().config.credentials()).resolves.toMatchObject({ accessKeyId: "chain" });
  });
});

describe("ScanContext clients", () => {
  it("caches regional clients until use() switches region", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const first = ctx.ec2();
    expect(ctx.ec2()).toBe(first);
    await expect(first.config.region()).resolves.toBe("eu-west-1");

    const destroy = vi.spyOn(first, "destroy");
    ctx.use("eu-north-1");
    expect(destroy).toHaveBeenCalledOnce();
    const second = ctx.ec2();
    expect(second).not.toBe(first);
    await expect(second.config.region()).resolves.toBe("eu-north-1");
    await expect(ctx.cloudwatch().config.region()).resolves.toBe("eu-north-1");
  });

  it("keeps Cost Explorer and Price List on us-east-1 and global clients across regions", async () => {
    const ctx = new ScanContext({ region: "eu-west-1" });
    const globals = [ctx.costExplorer(), ctx.pricing(), ctx.s3(), ctx.cloudfront(), ctx.route53(), ctx.savingsPlans()];
    await expect(ctx.costExplorer().config.region()).resolves.toBe("us-east-1");
    await expect(ctx.pricing().config.region()).resolves.toBe("us-east-1");

    ctx.use("ap-southeast-2");
    const after = [ctx.costExplorer(), ctx.pricing(), ctx.s3(), ctx.cloudfront(), ctx.route53(), ctx.savingsPlans()];
    after.forEach((client, i) => expect(client).toBe(globals[i]));
  });
});

describe("defaultRegions", () => {
  const saved = { ...process.env };
  const dirs: string[] = [];
  afterEach(() => {
    process.env = { ...saved };
    for (const dir of dirs.splice(0)) rmSync(dir, { recursive: true, force: true });
  });

  function useConfig(body: string): void {
    const dir = mkdtempSync(join(tmpdir(), "finops-"));
    dirs.push(dir);
    writeFileSync(join(dir, "config"), body);
    process.env.AWS_CONFIG_FILE = join(dir, "config");
    process.env.AWS_SHARED_CREDENTIALS_FILE = join(dir, "credentials");
    delete process.env.AWS_PROFILE;
  }

  it("reads the profile region from the shared config", async () => {
    useConfig("[default]\nregion = us-west-2\n[profile prod]\nregion = eu-north-1\n");
    await expect(defaultRegions("prod")).resolves.toEqual(["eu-north-1"]);
    await expect(defaultRegions()).resolves.toEqual(["us-west-2"]);
  });

  it("falls back to eu-west-1", async () => {
    useConfig("[profile prod]\noutput = json\n");
    await expect(defaultRegions("prod")).resolves.toEqual(["eu-west-1"]);
    await expect(defaultRegions("missing")).resolves.toEqual(["eu-west-1"]);
  });
});
