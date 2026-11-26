import type { ScanContext } from "./aws/context.js";
import { joinIdentity } from "./identity.js";
import {
  AnalyzerRegistry,
  DEFAULT_CONCURRENCY,
  type AnalyzerCatalog,
} from "./services/analyzer-registry.js";
import type { ActiveService, ServiceAnalysisResult } from "./types/dynamic-analysis.js";

export interface AnalyzeOptions {
  regions: readonly string[];
  /** Most analyzers in flight at once (the `--concurrency` flag). */
  concurrency?: number;
  /** Analyzer catalog; defaults to the built-in analyzers. */
  catalog?: AnalyzerCatalog;
  /** Called as each analyzer starts (region unset for global ones); the returned function when it ends. */
  onAnalyzer?: (serviceName: string, region: string | undefined) => (() => void) | void;
}

/**
 * Run the analyzers for the billed services from discovery.
 * Global analyzers run once; regional analyzers run once per region, one region at a time.
 * Within each pass the highest-spend services start first. Findings come back
 * joined to the scan's identity index (see joinIdentity).
 */
export async function analyzeServices(
  ctx: ScanContext,
  services: ActiveService[],
  options: AnalyzeOptions,
): Promise<ServiceAnalysisResult[]> {
  const concurrency = options.concurrency ?? DEFAULT_CONCURRENCY;
  const registry = new AnalyzerRegistry({}, options.catalog);
  await registry.registerAnalyzersForServices(services.map((s) => s.serviceName));

  const onGlobal = options.onAnalyzer && ((name: string) => options.onAnalyzer!(name, undefined));
  const results = await registry.analyzeAllServices(ctx, services, { concurrency, scope: "global", onAnalyzer: onGlobal });

  for (const region of options.regions) {
    // Switch only between passes: regional clients are destroyed on use().
    ctx.use(region);
    const onRegional = options.onAnalyzer && ((name: string) => options.onAnalyzer!(name, region));
    const regional = await registry.analyzeAllServices(ctx, services, { concurrency, scope: "regional", onAnalyzer: onRegional });
    results.push(...regional.map((result) => withRegion(result, region)));
  }
  // The single join point: identity (name, tags, exclusion) is attached here, before render.
  return joinIdentity(ctx, results);
}

/** Stamp the scanned region on a regional result and on findings that did not set one. */
function withRegion(result: ServiceAnalysisResult, region: string): ServiceAnalysisResult {
  return {
    ...result,
    region,
    recommendations: result.recommendations.map((r) => ({ ...r, region: r.region ?? region })),
    wasteDetected: result.wasteDetected.map((w) => ({ ...w, region: w.region ?? region })),
  };
}
