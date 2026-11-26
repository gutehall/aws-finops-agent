import {
  GetResourcesCommand,
  ResourceGroupsTaggingAPIClient,
  type ResourceTagMapping,
} from "@aws-sdk/client-resource-groups-tagging-api";
import { GLOBAL_REGION, type ScanContext } from "./aws/context.js";
import { maybeScanContext } from "./aws/scan-scope.js";
import { logger } from "./utils/logger.js";
import type {
  RightSizingRecommendation,
  ServiceAnalysisResult,
  WasteDetectionResult,
} from "./types/dynamic-analysis.js";

/** Tag values that opt a resource out of the scan. The single source of truth for the exclusion tags. */
export const EXCLUSION_TAGS: Readonly<Record<string, string>> = {
  CostOptimization: "disabled",
};

/** True when the tags opt the resource out (`CostOptimization=disabled`). */
export function isExcluded(tags: Readonly<Record<string, string>> | undefined): boolean {
  if (!tags) return false;
  return Object.entries(EXCLUSION_TAGS).some(([key, value]) => tags[key] === value);
}

/** Region key for resources of global services (CloudFront, Route 53, S3 without a known region). */
export const GLOBAL = "global";

type TagList = ReadonlyArray<{ Key?: string; Value?: string } | { key?: string; value?: string }>;
export type TagInput = TagList | Readonly<Record<string, string | undefined>> | null | undefined;

/**
 * Normalise SDK tags (`[{Key, Value}]`, `[{key, value}]` or a map) to a map.
 * `undefined` stays undefined (tags unknown); an empty list or map is `{}` (no tags).
 */
export function tagMap(tags: TagInput): Record<string, string> | undefined {
  if (tags === undefined || tags === null) return undefined;
  const out: Record<string, string> = {};
  if (Array.isArray(tags)) {
    for (const tag of tags as TagList) {
      const key = "Key" in tag ? tag.Key : (tag as { key?: string }).key;
      const value = "Key" in tag ? tag.Value : (tag as { value?: string }).value;
      if (key) out[key] = value ?? "";
    }
  } else {
    for (const [key, value] of Object.entries(tags as Record<string, string | undefined>)) out[key] = value ?? "";
  }
  return out;
}

export interface ResourceIdentity {
  id: string;
  region: string;
  /** The `Name` tag, else the API's name attribute; unset when neither exists. */
  name?: string;
  /** Every tag; `{}` when the resource has none, undefined when they are unknown. */
  tags?: Record<string, string>;
}

/** Resource identity recorded by analyzers while they hold the describe or list object. */
export class IdentityIndex {
  readonly #byKey = new Map<string, ResourceIdentity>();

  record(region: string, resource: { id: string; tags?: TagInput; name?: string }): ResourceIdentity {
    const tags = tagMap(resource.tags);
    const recorded: ResourceIdentity = { id: resource.id, region };
    const name = tags?.Name || resource.name || undefined;
    if (name) recorded.name = name;
    if (tags) recorded.tags = tags;

    const key = `${region}|${resource.id}`;
    const previous = this.#byKey.get(key);
    // A later record never forgets tags or a name an earlier one knew.
    const merged: ResourceIdentity = previous
      ? {
          ...previous,
          ...recorded,
          name: recorded.name ?? previous.name,
          // Merge, so a later call that saw no tags cannot erase an exclusion tag.
          tags: recorded.tags || previous.tags ? { ...previous.tags, ...recorded.tags } : undefined,
        }
      : recorded;
    if (merged.name === undefined) delete merged.name;
    if (merged.tags === undefined) delete merged.tags;
    this.#byKey.set(key, merged);
    return merged;
  }

  get(region: string, id: string): ResourceIdentity | undefined {
    return this.#byKey.get(`${region}|${id}`);
  }

  /**
   * The record for `id` of a global analyzer's finding, which carries no region:
   * the GLOBAL record, else the only regional one. An id seen in several regions is ambiguous.
   */
  find(id: string): ResourceIdentity | undefined {
    const global = this.get(GLOBAL, id);
    if (global) return global;
    const matches = [...this.#byKey.values()].filter((identity) => identity.id === id);
    return matches.length === 1 ? matches[0] : undefined;
  }

  get size(): number {
    return this.#byKey.size;
  }
}

const indexes = new WeakMap<ScanContext, IdentityIndex>();

/** The identity index owned by one scan. */
export function identityIndex(ctx: ScanContext): IdentityIndex {
  let index = indexes.get(ctx);
  if (!index) {
    index = new IdentityIndex();
    indexes.set(ctx, index);
  }
  return index;
}

/**
 * Record a resource for the current scan. Call it where the describe or list
 * object is in hand. `region` defaults to the scan's active region; pass
 * `GLOBAL` for global services. Does nothing outside a scan or without an id.
 */
export function recordIdentity(resource: {
  id: string | undefined | null;
  tags?: TagInput;
  name?: string | undefined;
  region?: string | undefined;
}): void {
  const ctx = maybeScanContext();
  if (!ctx || !resource.id) return;
  identityIndex(ctx).record(resource.region || ctx.region, {
    id: resource.id,
    tags: resource.tags,
    name: resource.name,
  });
}

/**
 * Resource types for the `GetResources` fallback, keyed by the analyzer's
 * serviceName. Specific types where known, else the service prefix.
 */
export const TAGGING_RESOURCE_TYPES: Readonly<Record<string, readonly string[]>> = {
  "EC2": ["ec2:instance"],
  "EBS": ["ec2:volume"],
  "NAT Gateway": ["ec2:natgateway", "ec2:vpc-endpoint"],
  "VPC": ["ec2"],
  "Transit Gateway": ["ec2", "route53"],
  "S3": ["s3"],
  "RDS": ["rds:db"],
  "Database": ["rds", "neptune-db"],
  "DocumentDB": ["rds:cluster", "rds:db"],
  "ELB": ["elasticloadbalancing:loadbalancer"],
  "ElastiCache": ["elasticache"],
  "Lambda": ["lambda:function"],
  "OpenSearch": ["es:domain"],
  "SageMaker": ["sagemaker"],
  "ECS": ["ecs"],
  "Fargate": ["ecs:task"],
  "EKS": ["eks"],
  "Redshift": ["redshift:cluster"],
  "ECR": ["ecr:repository"],
  "API Gateway": ["apigateway"],
  "SQS": ["sqs"],
  "Workflow": ["states", "events"],
  "Storage": ["elasticfilesystem", "fsx", "glacier"],
  "Direct Connect": ["directconnect"],
  "Analytics": ["elasticmapreduce", "glue", "kinesis"],
  "CloudWatch": ["cloudwatch", "logs"],
  "Backup": ["backup"],
  "MSK": ["kafka"],
  "MQ": ["mq"],
  "CloudTrail": ["cloudtrail"],
  "Bedrock": ["bedrock"],
  "WAF": ["wafv2"],
  "Config": ["config"],
  "GuardDuty": ["guardduty"],
  "Macie": ["macie2"],
  "CodeBuild": ["codebuild"],
  "Connect": ["connect"],
  "WorkSpaces": ["workspaces"],
  "KMS": ["kms"],
  "Inspector": ["inspector2"],
  "Timestream": ["timestream"],
  "X-Ray": ["xray"],
  "Transfer": ["transfer"],
  "Outposts": ["outposts"],
  "Amazon Q": ["qbusiness"],
  "CloudFront": ["cloudfront"],
  "Route 53": ["route53"],
};

type Finding = RightSizingRecommendation | WasteDetectionResult;

/**
 * Join findings to the scan's identity index by resource id and region, fill
 * misses from one `GetResources` pagination per service and region, and drop
 * findings for resources tagged `CostOptimization=disabled`.
 */
export async function joinIdentity(ctx: ScanContext, results: ServiceAnalysisResult[]): Promise<ServiceAnalysisResult[]> {
  const index = identityIndex(ctx);
  const lookup = (finding: Finding, region: string | undefined): ResourceIdentity | undefined =>
    region ? index.get(region, finding.resourceId) : index.find(finding.resourceId);

  // Fallback lookups: one GetResources pagination per (service, region), shared by its misses.
  const pages = new Map<string, Promise<ResourceTagMapping[]>>();
  const fallback = (serviceName: string, region: string | undefined): Promise<ResourceTagMapping[]> | undefined => {
    const types = TAGGING_RESOURCE_TYPES[serviceName];
    if (!types) return undefined;
    const apiRegion = region ?? GLOBAL_REGION;
    const key = `${serviceName}|${apiRegion}`;
    let page = pages.get(key);
    if (!page) {
      page = listTaggedResources(ctx, apiRegion, types);
      pages.set(key, page);
    }
    return page;
  };

  const join = async <T extends Finding>(finding: T, result: ServiceAnalysisResult): Promise<T | null> => {
    const region = finding.region ?? result.region;
    let identity = lookup(finding, region);
    if (!identity?.tags) {
      // Tags unknown: look in the finding's region, else the region recorded for it (an S3 bucket's).
      const knownRegion = identity && identity.region !== GLOBAL ? identity.region : undefined;
      const resources = fallback(result.serviceName, region ?? knownRegion);
      const match = resources && matchArn(await resources, finding.resourceId);
      if (match) {
        const tags = tagMap(match.Tags ?? []) ?? {};
        identity = {
          id: finding.resourceId,
          region: region ?? identity?.region ?? GLOBAL,
          ...(tags.Name || identity?.name ? { name: tags.Name || identity?.name } : {}),
          tags,
        };
      }
    }
    if (!identity) return finding;
    if (isExcluded(identity.tags)) return null;
    const joined: T = { ...finding };
    if (identity.name !== undefined && joined.name === undefined) joined.name = identity.name;
    if (identity.tags !== undefined) joined.tags = identity.tags;
    // Global analyzers' findings carry no region; take the recorded one (e.g. an S3 bucket's).
    if (joined.region === undefined && identity.region !== GLOBAL) joined.region = identity.region;
    return joined;
  };

  return Promise.all(
    results.map(async (result) => {
      const [recommendations, wasteDetected] = await Promise.all([
        Promise.all(result.recommendations.map((f) => join(f, result))),
        Promise.all(result.wasteDetected.map((f) => join(f, result))),
      ]);
      return {
        ...result,
        recommendations: recommendations.filter((f): f is RightSizingRecommendation => f !== null),
        wasteDetected: wasteDetected.filter((f): f is WasteDetectionResult => f !== null),
      };
    }),
  );
}

/** The resource whose ARN ends with `/id` or `:id`. ARNs are only ever read, never built. */
function matchArn(resources: ResourceTagMapping[], id: string): ResourceTagMapping | undefined {
  return resources.find((r) => r.ResourceARN !== undefined && (r.ResourceARN.endsWith(`/${id}`) || r.ResourceARN.endsWith(`:${id}`)));
}

async function listTaggedResources(ctx: ScanContext, region: string, types: readonly string[]): Promise<ResourceTagMapping[]> {
  // Pinned per region: the join runs after the scan, so it must not switch ctx.use().
  const client = ctx.global(ResourceGroupsTaggingAPIClient, region);
  const out: ResourceTagMapping[] = [];
  let token: string | undefined;
  try {
    do {
      const page = await client.send(
        new GetResourcesCommand({ ResourceTypeFilters: [...types], ...(token ? { PaginationToken: token } : {}) }),
      );
      out.push(...(page.ResourceTagMappingList ?? []));
      token = page.PaginationToken || undefined;
    } while (token);
  } catch (error) {
    // Without tag:GetResources the misses keep no identity; say so rather than drop tags silently.
    logger.warn(`[identity] GetResources failed in ${region}; ${out.length} resources read before the error:`, error);
  }
  return out;
}
