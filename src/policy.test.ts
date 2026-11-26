import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = import.meta.dirname;
const policy = JSON.parse(readFileSync(join(SRC, "..", "iam", "read-only-policy.json"), "utf8")) as {
  Statement: { Effect: string; Action: string[]; Resource: string }[];
};
const allowed = new Set(policy.Statement.filter((s) => s.Effect === "Allow").flatMap((s) => s.Action));

/** SDK client package → IAM service prefix, where they differ. */
const PREFIX: Record<string, string> = {
  "api-gateway": "apigateway", "application-auto-scaling": "application-autoscaling", "cloudwatch-logs": "logs",
  "config-service": "config", "cost-explorer": "ce", "direct-connect": "directconnect", docdb: "rds", neptune: "rds",
  efs: "elasticfilesystem", "elastic-load-balancing-v2": "elasticloadbalancing", emr: "elasticmapreduce", eventbridge: "events",
  opensearch: "es", "resource-groups-tagging-api": "tag", "route-53": "route53", sfn: "states", "timestream-write": "timestream",
};
/** API operations whose IAM action has another name. */
const RENAME: Record<string, string> = {
  "s3:GetBucketAccelerateConfiguration": "s3:GetAccelerateConfiguration",
  "s3:GetBucketIntelligentTieringConfiguration": "s3:GetIntelligentTieringConfiguration",
  "s3:GetBucketLifecycleConfiguration": "s3:GetLifecycleConfiguration",
  "s3:GetBucketReplication": "s3:GetReplicationConfiguration",
  "s3:ListBuckets": "s3:ListAllMyBuckets",
};

/** Allowed although no command maps to them, each for a stated reason. */
const EXTRA: Record<string, string> = {
  "ce:GetCostForecast": "named in the plan for the read-only policy",
  "timestream:DescribeEndpoints": "the Timestream SDK calls it for endpoint discovery",
  "ecs:ListTagsForResource": "DescribeServices and DescribeTasks with include=TAGS read tags",
};

function iamAction(client: string, command: string): string {
  const prefix = PREFIX[client] ?? client;
  if (prefix === "apigateway") return "apigateway:GET"; // API Gateway authorizes reads by HTTP verb
  const action = `${prefix}:${command.replace(/Command$/, "")}`;
  return RENAME[action] ?? action;
}

function sources(dir = SRC): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sources(path);
    return entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts") ? [path] : [];
  });
}

function calledActions(): Set<string> {
  const actions = new Set<string>();
  for (const path of sources()) {
    const code = readFileSync(path, "utf8");
    for (const match of code.matchAll(/import\s*(?:type\s*)?\{([^}]*)\}\s*from\s*["']@aws-sdk\/client-([^"']+)["']/g)) {
      for (const part of match[1]!.split(",")) {
        const name = part.trim().replace(/^type\s+/, "").split(/\s+as\s+/)[0]!;
        if (name.endsWith("Command")) actions.add(iamAction(match[2]!, name));
      }
    }
  }
  return actions;
}

describe("iam/read-only-policy.json", () => {
  it("allows every action the scan calls", () => {
    const missing = [...calledActions()].filter((a) => !allowed.has(a));
    expect(missing).toEqual([]);
  });

  it("allows nothing the scan does not call, apart from the listed extras", () => {
    const called = calledActions();
    const unused = [...allowed].filter((a) => !called.has(a) && !(a in EXTRA));
    expect(unused).toEqual([]);
  });

  it("allows the reads the plan names", () => {
    for (const action of ["ce:GetCostAndUsage", "ce:GetCostForecast", "pricing:GetProducts", "sts:GetCallerIdentity",
      "tag:GetResources", "savingsplans:DescribeSavingsPlans", "ec2:DescribeSpotPriceHistory"]) {
      expect(allowed.has(action), action).toBe(true);
    }
  });

  it("allows reads only, and nothing from Athena", () => {
    const notRead = [...allowed].filter((a) => !/^[a-z0-9-]+:(Describe|Get|List|BatchGet)\w+$/.test(a) && a !== "apigateway:GET");
    expect(notRead).toEqual([]);
    expect([...allowed].filter((a) => a.startsWith("athena:") || a.includes("*"))).toEqual([]);
    expect(policy.Statement.every((s) => s.Effect === "Allow")).toBe(true);
  });
});
