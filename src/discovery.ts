import {
  GetCostAndUsageCommand,
  type GetCostAndUsageCommandInput,
  type GetCostAndUsageCommandOutput,
} from "@aws-sdk/client-cost-explorer";
import type { ScanContext } from "./aws/context.js";
import { getServiceMapping, type ActiveService } from "./types/dynamic-analysis.js";

export const DEFAULT_DAYS = 30;

/** A billed service. `spend` is the total for the window; `monthlyCost` scales it to 30 days. */
export interface BilledService extends ActiveService {
  spend: number;
}

export interface RegionalSpend {
  serviceName: string;
  region: string;
  spend: number;
}

export interface Inventory {
  start: string;
  end: string;
  days: number;
  currency: string;
  totalSpend: number;
  /** Every service with spend above zero, highest spend first. */
  services: BilledService[];
  /** Spend per service and region, highest first, for the report bars. */
  byRegion: RegionalSpend[];
}

interface GroupTotal {
  keys: string[];
  cost: number;
  usage: number;
  currency: string;
}

/**
 * List every billed service in the account from Cost Explorer.
 * Cost Explorer is the only cost source; services without an analyzer stay in the inventory.
 */
export async function discoverServices(
  ctx: ScanContext,
  days = DEFAULT_DAYS,
  now = new Date(),
): Promise<Inventory> {
  if (!Number.isInteger(days) || days < 1) throw new Error(`days must be a positive integer, got ${days}`);
  const end = isoDate(now);
  const start = isoDate(new Date(now.getTime() - days * 86_400_000));
  const base = {
    TimePeriod: { Start: start, End: end },
    Granularity: "MONTHLY",
    Metrics: ["BlendedCost", "UsageQuantity"],
  } satisfies GetCostAndUsageCommandInput;

  const [byService, byServiceRegion] = await Promise.all([
    sumGroups(ctx, { ...base, GroupBy: [{ Type: "DIMENSION", Key: "SERVICE" }] }),
    sumGroups(ctx, {
      ...base,
      GroupBy: [
        { Type: "DIMENSION", Key: "SERVICE" },
        { Type: "DIMENSION", Key: "REGION" },
      ],
    }),
  ]);

  const services: BilledService[] = byService
    .filter((t) => t.cost > 0)
    .map((t) => {
      const serviceName = t.keys[0] ?? "Unknown";
      const mapping = getServiceMapping(serviceName);
      return {
        serviceName,
        awsServiceCode: mapping?.awsServiceCode ?? "unknown",
        spend: t.cost,
        monthlyCost: (t.cost * 30) / days,
        usageQuantity: t.usage,
        currency: t.currency,
        hasAnalyzer: mapping?.hasAnalyzer ?? false,
      };
    })
    .sort((a, b) => b.spend - a.spend);

  const byRegion: RegionalSpend[] = byServiceRegion
    .filter((t) => t.cost > 0)
    .map((t) => ({ serviceName: t.keys[0] ?? "Unknown", region: t.keys[1] || "global", spend: t.cost }))
    .sort((a, b) => b.spend - a.spend);

  return {
    start,
    end,
    days,
    currency: services[0]?.currency ?? "USD",
    totalSpend: services.reduce((sum, s) => sum + s.spend, 0),
    services,
    byRegion,
  };
}

/** Follow NextPageToken and sum every group across every ResultsByTime bucket. */
async function sumGroups(
  ctx: ScanContext,
  input: GetCostAndUsageCommandInput,
): Promise<GroupTotal[]> {
  const totals = new Map<string, GroupTotal>();
  let token: string | undefined;
  do {
    const page: GetCostAndUsageCommandOutput = await ctx
      .costExplorer()
      .send(new GetCostAndUsageCommand({ ...input, NextPageToken: token }));
    for (const bucket of page.ResultsByTime ?? []) {
      for (const group of bucket.Groups ?? []) {
        const keys = group.Keys ?? [];
        const id = JSON.stringify(keys);
        const entry = totals.get(id) ?? { keys, cost: 0, usage: 0, currency: "USD" };
        entry.cost += amount(group.Metrics?.BlendedCost?.Amount);
        entry.usage += amount(group.Metrics?.UsageQuantity?.Amount);
        entry.currency = group.Metrics?.BlendedCost?.Unit ?? entry.currency;
        totals.set(id, entry);
      }
    }
    token = page.NextPageToken;
  } while (token);
  return [...totals.values()];
}

function amount(value: string | undefined): number {
  const n = Number.parseFloat(value ?? "0");
  return Number.isFinite(n) ? n : 0;
}

function isoDate(date: Date): string {
  return date.toISOString().slice(0, 10);
}
