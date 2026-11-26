/**
 * Analyzer Registry
 *
 * Central management system for service analyzers.
 * Only lazy-load mode is kept: analyzers are imported for the billed services
 * whose SERVICE_MAPPINGS entry has `hasAnalyzer: true`. Customer plugins are
 * not supported.
 */

import type { ScanContext } from '../aws/context.js';
import { withScanContext } from '../aws/scan-scope.js';
import {
  type ServiceAnalyzer,
  type ServiceAnalysisResult,
  type ActiveService,
  type AnalyzerConfig,
  DEFAULT_ANALYZER_CONFIG,
  getServiceMapping,
} from '../types/dynamic-analysis.js';
import type { OptimizationRecommendation } from '../types/index.js';
import type { PriceSource } from './aws-pricing-service.js';
import { logger } from '../utils/logger.js';

export type AnalyzerScope = 'regional' | 'global';

/** How to load one analyzer. Several friendly names may share one entry. */
export interface AnalyzerEntry {
  /** Regional analyzers run once per scanned region; global analyzers run once. */
  scope: AnalyzerScope;
  load: () => Promise<ServiceAnalyzer>;
  /**
   * `embedded`: the analyzer prices only from its own tables, so its priced
   * findings are `legacy-table`. Otherwise findings carry the source they set.
   */
  pricing?: 'embedded';
}

export interface AnalyzerCatalog {
  /** Analyzer id → loader. */
  analyzers: Record<string, AnalyzerEntry>;
  /** SERVICE_MAPPINGS friendlyName → analyzer id. */
  services: Record<string, string>;
}

export interface RegisteredAnalyzer {
  id: string;
  scope: AnalyzerScope;
  analyzer: ServiceAnalyzer;
  pricing?: 'embedded';
}

type AnalyzerFunction = () => Promise<OptimizationRecommendation[]>;

/** Wrap a function-based analyzer (src/lambdas/analyzers) in the ServiceAnalyzer interface. */
function fn(serviceName: string, load: () => Promise<AnalyzerFunction>): () => Promise<ServiceAnalyzer> {
  return async () => {
    const [{ FunctionBasedAnalyzerAdapter }, analyzerFunction] = await Promise.all([
      import('../analyzers/function-based-analyzer-adapter.js'),
      load(),
    ]);
    return new FunctionBasedAnalyzerAdapter(serviceName, analyzerFunction);
  };
}

const regional = (load: () => Promise<ServiceAnalyzer>): AnalyzerEntry => ({ scope: 'regional', load });
const global = (load: () => Promise<ServiceAnalyzer>): AnalyzerEntry => ({ scope: 'global', load });
const embedded = (entry: AnalyzerEntry): AnalyzerEntry => ({ ...entry, pricing: 'embedded' });

/**
 * Built-in analyzers. Left out on purpose (their mappings stay, but no analyzer is wired):
 * DynamoDB and Secrets Manager (the scan does not call those services), Athena and SNS
 * (only their calls were dropped from the analytics and messaging analyzers).
 */
export const BUILT_IN_ANALYZERS: AnalyzerCatalog = {
  analyzers: {
    ec2: regional(async () => new (await import('../analyzers/ec2-analyzer.js')).EC2Analyzer()),
    s3: global(async () => new (await import('../analyzers/s3-analyzer.js')).S3Analyzer()),
    ebs: embedded(regional(async () => new (await import('../analyzers/ebs-analyzer.js')).EBSAnalyzer())),
    rds: regional(fn('RDS', async () => (await import('../lambdas/analyzers/rds-analyzer.js')).analyzeRDSInstances)),
    ecs: regional(async () => {
      const { ECSComprehensiveAnalyzer } = await import('../analyzers/ecs-comprehensive-analyzer.js');
      return ecsAnalyzer(new ECSComprehensiveAnalyzer());
    }),
    fargate: regional(fn('Fargate', async () => (await import('../lambdas/analyzers/fargate-analyzer.js')).analyzeFargateTasks)),
    lambda: embedded(regional(fn('Lambda', async () => (await import('../lambdas/analyzers/lambda-analyzer.js')).analyzeLambdaFunctions))),
    apigateway: regional(fn('API Gateway', async () => (await import('../lambdas/analyzers/apigateway-analyzer.js')).analyzeApiGateways)),
    messaging: regional(fn('SQS', async () => (await import('../lambdas/analyzers/messaging-analyzer.js')).analyzeMessagingServices)),
    workflow: embedded(regional(fn('Workflow', async () => (await import('../lambdas/analyzers/workflow-analyzer.js')).analyzeWorkflowServices))),
    eks: regional(fn('EKS', async () => (await import('../lambdas/analyzers/eks-analyzer.js')).analyzeEKSClusters)),
    cloudfront: embedded(global(async () => new (await import('../analyzers/cloudfront-analyzer.js')).CloudFrontAnalyzer())),
    redshift: regional(fn('Redshift', async () => (await import('../lambdas/analyzers/redshift-analyzer.js')).analyzeRedshiftClusters)),
    ecr: embedded(regional(fn('ECR', async () => (await import('../lambdas/analyzers/ecr-analyzer.js')).analyzeECRRepositories))),
    sagemaker: regional(async () => new (await import('../analyzers/sagemaker-analyzer.js')).SageMakerAnalyzer()),
    elasticache: regional(async () => new (await import('../analyzers/elasticache-analyzer.js')).ElastiCacheAnalyzer()),
    elb: embedded(regional(fn('ELB', async () => (await import('../lambdas/analyzers/elb-analyzer.js')).analyzeLoadBalancers))),
    natgateway: embedded(regional(async () => new (await import('../analyzers/nat-gateway-analyzer.js')).NatGatewayAnalyzer())),
    vpc: regional(fn('VPC', async () => (await import('../lambdas/analyzers/vpc-analyzer.js')).analyzeVpc)),
    storage: regional(fn('Storage', async () => (await import('../lambdas/analyzers/storage-analyzer.js')).analyzeStorageServices)),
    database: embedded(regional(fn('Database', async () => (await import('../lambdas/analyzers/database-analyzer.js')).analyzeDatabaseServices))),
    opensearch: regional(async () => new (await import('../analyzers/opensearch-analyzer.js')).OpenSearchAnalyzer()),
    route53: embedded(global(fn('Route 53', async () => (await import('../lambdas/analyzers/route53-analyzer.js')).analyzeRoute53))),
    directconnect: embedded(regional(fn('Direct Connect', async () => (await import('../lambdas/analyzers/directconnect-analyzer.js')).analyzeDirectConnect))),
    networking: embedded(regional(fn('Transit Gateway', async () => (await import('../lambdas/analyzers/networking-analyzer.js')).analyzeNetworkingServices))),
    analytics: embedded(regional(fn('Analytics', async () => (await import('../lambdas/analyzers/analytics-analyzer.js')).analyzeAnalyticsServices))),
    cloudwatch: embedded(regional(fn('CloudWatch', async () => (await import('../lambdas/analyzers/cloudwatch-analyzer.js')).analyzeCloudWatch))),
    backup: embedded(regional(fn('Backup', async () => (await import('../lambdas/analyzers/backup-analyzer.js')).analyzeBackupServices))),
    msk: embedded(regional(fn('MSK', async () => (await import('../lambdas/analyzers/msk-analyzer.js')).analyzeMSKClusters))),
    mq: embedded(regional(fn('MQ', async () => (await import('../lambdas/analyzers/mq-analyzer.js')).analyzeMQBrokers))),
    cloudtrail: embedded(regional(fn('CloudTrail', async () => (await import('../lambdas/analyzers/cloudtrail-analyzer.js')).analyzeCloudTrail))),
    documentdb: embedded(regional(fn('DocumentDB', async () => (await import('../lambdas/analyzers/documentdb-analyzer.js')).analyzeDocumentDB))),
    bedrock: embedded(regional(fn('Bedrock', async () => (await import('../lambdas/analyzers/bedrock-analyzer.js')).analyzeBedrock))),
    waf: embedded(regional(fn('WAF', async () => (await import('../lambdas/analyzers/waf-analyzer.js')).analyzeWAF))),
    config: embedded(regional(fn('Config', async () => (await import('../lambdas/analyzers/config-analyzer.js')).analyzeConfig))),
    guardduty: embedded(regional(fn('GuardDuty', async () => (await import('../lambdas/analyzers/guardduty-analyzer.js')).analyzeGuardDuty))),
    macie: embedded(regional(fn('Macie', async () => (await import('../lambdas/analyzers/macie-analyzer.js')).analyzeMacie))),
    codebuild: embedded(regional(fn('CodeBuild', async () => (await import('../lambdas/analyzers/codebuild-analyzer.js')).analyzeCodeBuild))),
    connect: embedded(regional(fn('Connect', async () => (await import('../lambdas/analyzers/connect-analyzer.js')).analyzeConnect))),
    workspaces: embedded(regional(fn('WorkSpaces', async () => (await import('../lambdas/analyzers/workspaces-analyzer.js')).analyzeWorkSpaces))),
    kms: embedded(regional(fn('KMS', async () => (await import('../lambdas/analyzers/kms-analyzer.js')).analyzeKMS))),
    inspector: embedded(regional(fn('Inspector', async () => (await import('../lambdas/analyzers/inspector-analyzer.js')).analyzeInspector))),
    timestream: embedded(regional(fn('Timestream', async () => (await import('../lambdas/analyzers/timestream-analyzer.js')).analyzeTimestream))),
    xray: embedded(regional(fn('X-Ray', async () => (await import('../lambdas/analyzers/xray-analyzer.js')).analyzeXRay))),
    transfer: embedded(regional(fn('Transfer', async () => (await import('../lambdas/analyzers/transfer-analyzer.js')).analyzeTransfer))),
    outposts: embedded(regional(fn('Outposts', async () => (await import('../lambdas/analyzers/outposts-analyzer.js')).analyzeOutposts))),
    amazonq: embedded(regional(fn('Amazon Q', async () => (await import('../lambdas/analyzers/amazon-q-analyzer.js')).analyzeAmazonQ))),
    support: global(fn('Support', async () => (await import('../lambdas/analyzers/support-analyzer.js')).analyzeSupport)),
  },
  services: {
    'EC2': 'ec2',
    'S3': 's3',
    'EBS': 'ebs',
    'RDS': 'rds',
    'ECS': 'ecs',
    'Fargate': 'fargate',
    'Lambda': 'lambda',
    'API Gateway': 'apigateway',
    'SQS': 'messaging',
    'Step Functions': 'workflow',
    'EventBridge': 'workflow',
    'EKS': 'eks',
    'CloudFront': 'cloudfront',
    'Redshift': 'redshift',
    'ECR': 'ecr',
    'SageMaker': 'sagemaker',
    'ElastiCache': 'elasticache',
    'ELB': 'elb',
    'Network Routing': 'natgateway',
    'VPC': 'vpc',
    'EFS': 'storage',
    'FSx': 'storage',
    'Glacier': 'storage',
    'Aurora': 'database',
    'Neptune': 'database',
    'OpenSearch': 'opensearch',
    'Route 53': 'route53',
    'Direct Connect': 'directconnect',
    'Transit Gateway': 'networking',
    'EMR': 'analytics',
    'Glue': 'analytics',
    'Kinesis': 'analytics',
    'CloudWatch': 'cloudwatch',
    'Backup': 'backup',
    'MSK': 'msk',
    'MQ': 'mq',
    'CloudTrail': 'cloudtrail',
    'DocumentDB': 'documentdb',
    'Bedrock': 'bedrock',
    'WAF': 'waf',
    'Config': 'config',
    'GuardDuty': 'guardduty',
    'Macie': 'macie',
    'CodeBuild': 'codebuild',
    'Connect': 'connect',
    'WorkSpaces': 'workspaces',
    'KMS': 'kms',
    'Inspector': 'inspector',
    'Timestream': 'timestream',
    'X-Ray': 'xray',
    'Transfer': 'transfer',
    'Outposts': 'outposts',
    'Amazon Q': 'amazonq',
    'Support': 'support',
  },
};

/**
 * The comprehensive ECS analyzer must not go through the function adapter: it
 * filters on OptimizationRecommendation.actionType and would drop every ECS
 * finding. Pass its right-sizing and waste results through instead.
 */
function ecsAnalyzer(ecs: { analyze(): Promise<{ recommendations: ServiceAnalysisResult['recommendations']; wasteDetected: ServiceAnalysisResult['wasteDetected']; totalMonthlyCost: number; services: unknown[] }> }): ServiceAnalyzer {
  const run = () => ecs.analyze();
  return {
    serviceName: 'ECS',
    version: '1.0.0',
    enabled: true,
    priority: 5,
    async analyze() {
      const startTime = Date.now();
      const result = await run();
      return {
        serviceName: 'ECS',
        analyzed: true,
        resourceCount: result.services.length,
        totalMonthlyCost: result.totalMonthlyCost,
        recommendations: result.recommendations,
        wasteDetected: result.wasteDetected,
        metrics: {},
        analysisTime: Date.now() - startTime,
      };
    },
    async detectWaste() {
      return (await run()).wasteDetected;
    },
    async getRightSizingRecommendations() {
      return (await run()).recommendations;
    },
  };
}

export class AnalyzerRegistry {
  private readonly config: AnalyzerConfig;
  private readonly catalog: AnalyzerCatalog;
  /** Analyzer id → loaded analyzer. */
  private readonly loaded = new Map<string, RegisteredAnalyzer>();

  constructor(config: Partial<AnalyzerConfig> = {}, catalog: AnalyzerCatalog = BUILT_IN_ANALYZERS) {
    this.config = { ...DEFAULT_ANALYZER_CONFIG, ...config };
    this.catalog = catalog;
  }

  /**
   * Register analyzers for specific services (lazy loading).
   * Cost Explorer names without a mapping, with `hasAnalyzer: false`, or without a
   * wired analyzer are skipped.
   */
  async registerAnalyzersForServices(serviceNames: string[]): Promise<void> {
    const ids = new Set<string>();
    for (const costExplorerName of serviceNames) {
      const id = this.analyzerIdFor(costExplorerName);
      if (id) ids.add(id);
    }

    await Promise.all(
      [...ids].filter((id) => !this.loaded.has(id)).map(async (id) => {
        const entry = this.catalog.analyzers[id];
        if (!entry) {
          logger.warn(`No analyzer registered under ${id}`);
          return;
        }
        try {
          this.loaded.set(id, { id, scope: entry.scope, pricing: entry.pricing, analyzer: await entry.load() });
        } catch (error) {
          logger.warn(`Failed to register analyzer ${id}`, { error });
        }
      }),
    );
  }

  /** Register an already-built analyzer under `id`, e.g. from a test. */
  register(id: string, analyzer: ServiceAnalyzer, scope: AnalyzerScope = 'regional'): void {
    if (this.loaded.has(id)) {
      logger.warn(`Analyzer ${id} already registered, overwriting`);
    }
    this.loaded.set(id, { id, scope, analyzer });
  }

  /** The registered analyzer for a Cost Explorer service name, if any. */
  getAnalyzer(costExplorerName: string): RegisteredAnalyzer | undefined {
    const id = this.analyzerIdFor(costExplorerName);
    return id ? this.loaded.get(id) : undefined;
  }

  hasAnalyzer(costExplorerName: string): boolean {
    return this.getAnalyzer(costExplorerName) !== undefined;
  }

  getAllAnalyzers(): RegisteredAnalyzer[] {
    return [...this.loaded.values()];
  }

  private analyzerIdFor(costExplorerName: string): string | undefined {
    const mapping = getServiceMapping(costExplorerName);
    if (!mapping?.hasAnalyzer) return undefined;
    return this.catalog.services[mapping.friendlyName];
  }

  /**
   * Analyze a single service in the context's active region.
   */
  async analyzeService(ctx: ScanContext, service: ActiveService): Promise<ServiceAnalysisResult> {
    const registered = this.getAnalyzer(service.serviceName);
    const failed = (error: string, analysisTime = 0): ServiceAnalysisResult => ({
      serviceName: service.serviceName,
      analyzed: false,
      resourceCount: 0,
      totalMonthlyCost: service.monthlyCost,
      recommendations: [],
      wasteDetected: [],
      metrics: {},
      analysisTime,
      error,
    });

    if (!registered) return failed('No analyzer available for this service');
    if (!registered.analyzer.enabled) return failed('Analyzer is disabled');

    const startTime = Date.now();
    try {
      const result = await withScanContext(ctx, () => registered.analyzer.analyze(ctx));
      return { ...assembleFindings(result, registered.pricing), analysisTime: Date.now() - startTime };
    } catch (error) {
      logger.error(`Error analyzing ${service.serviceName}`, error);
      return failed(error instanceof Error ? error.message : 'Unknown error', Date.now() - startTime);
    }
  }

  /**
   * Analyze services in the context's active region, highest spend first, with at
   * most `concurrency` analyzers in flight. Services that share an analyzer run it
   * once, at the position of the highest-spending one. `scope` limits the run to
   * regional or global analyzers.
   */
  async analyzeAllServices(
    ctx: ScanContext,
    services: ActiveService[],
    options: {
      concurrency?: number;
      scope?: AnalyzerScope;
      /** Called as each analyzer starts; the returned function is called when it ends. */
      onAnalyzer?: (serviceName: string) => (() => void) | void;
    } = {},
  ): Promise<ServiceAnalysisResult[]> {
    const concurrency = Math.max(1, options.concurrency ?? DEFAULT_CONCURRENCY);
    const queue: ActiveService[] = [];
    const seen = new Set<string>();

    for (const service of this.filterServices(services).sort((a, b) => b.monthlyCost - a.monthlyCost)) {
      const registered = this.getAnalyzer(service.serviceName);
      if (!registered || seen.has(registered.id)) continue;
      if (options.scope && registered.scope !== options.scope) continue;
      seen.add(registered.id);
      queue.push(service);
    }

    const results = await runPool(queue, concurrency, async (service) => {
      const done = options.onAnalyzer?.(service.serviceName);
      try {
        return await this.analyzeService(ctx, service);
      } finally {
        done?.();
      }
    });

    const successful = results.filter((r) => r.analyzed).length;
    logger.info(`Analysis complete: ${successful}/${queue.length} services analyzed successfully`);
    return results;
  }

  private filterServices(services: ActiveService[]): ActiveService[] {
    let servicesToAnalyze = services;
    if (this.config.minCostThreshold > 0) {
      servicesToAnalyze = servicesToAnalyze.filter((s) => s.monthlyCost >= this.config.minCostThreshold);
    }
    if (this.config.includeServices.length > 0) {
      servicesToAnalyze = servicesToAnalyze.filter((s) => this.config.includeServices.includes(s.serviceName));
    }
    if (this.config.excludeServices.length > 0) {
      servicesToAnalyze = servicesToAnalyze.filter((s) => !this.config.excludeServices.includes(s.serviceName));
    }
    return servicesToAnalyze;
  }
}

/**
 * The one place findings are finalised for every analyzer: a recommendation that
 * saves nothing is omitted, and an embedded-pricing analyzer's priced findings are
 * marked `legacy-table`. Waste findings are kept as reported.
 */
export function assembleFindings(result: ServiceAnalysisResult, pricing?: 'embedded'): ServiceAnalysisResult {
  const source = <T extends { priceSource?: PriceSource }>(finding: T, amount: number): T => {
    // An unresolved price stays 0 and has no source.
    if (amount <= 0) return { ...finding, priceSource: undefined };
    if (pricing === 'embedded' && finding.priceSource === undefined) return { ...finding, priceSource: 'legacy-table' };
    return finding;
  };
  return {
    ...result,
    recommendations: result.recommendations
      .filter((r) => r.estimatedMonthlySavings > 0)
      .map((r) => source(r, r.estimatedMonthlySavings)),
    wasteDetected: result.wasteDetected.map((w) => source(w, w.estimatedMonthlyCost)),
  };
}

export const DEFAULT_CONCURRENCY = 4;

/** Run `task` over `items` in order with at most `limit` in flight; results keep item order. */
export async function runPool<T, R>(items: readonly T[], limit: number, task: (item: T) => Promise<R>): Promise<R[]> {
  const results = new Array<R>(items.length);
  // Workers share one iterator, so each item is taken exactly once, in order.
  const queue = items.entries();
  const worker = async (): Promise<void> => {
    for (const [index, item] of queue) results[index] = await task(item);
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return results;
}
