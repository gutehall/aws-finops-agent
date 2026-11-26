import {
  SageMakerClient,
  ListNotebookInstancesCommand,
  DescribeNotebookInstanceCommand,
  ListEndpointsCommand,
  DescribeEndpointCommand,
  ListTrainingJobsCommand,
  ListProcessingJobsCommand,
  ListDomainsCommand,
  ListPipelinesCommand,
  ListPipelineExecutionsCommand,
  ListAppsCommand,
  type NotebookInstanceSummary,
  type EndpointSummary,
  type TrainingJobSummary,
  type ProcessingJobSummary,
} from '@aws-sdk/client-sagemaker';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import {
  type ServiceAnalyzer,
  type ServiceAnalysisResult,
  type WasteDetectionResult,
  type RightSizingRecommendation,
} from '../types/dynamic-analysis.js';
import { AWSPricingService, combinedSource, legacyPrice, type PriceQuote } from '../services/aws-pricing-service.js';
import { getConfig } from '../config.js';
import { logger } from '../utils/logger.js';
import { regionalClient, scanRegion } from '../aws/scan-scope.js';
import { isExcluded as isExcludedByTags, recordIdentity } from '../identity.js';

const smClient = regionalClient(SageMakerClient);
const cwClient = regionalClient(CloudWatchClient);
const pricingService = new AWSPricingService();

// Fallback hourly pricing by instance family (eu-west-1 on-demand)
const SM_INSTANCE_HOURLY: Record<string, number> = {
  'ml.t3': 0.05,
  'ml.m5': 0.23,
  'ml.m5d': 0.30,
  'ml.c5': 0.20,
  'ml.p3': 3.06,
  'ml.p3dn': 3.50,
  'ml.p4': 10.00,
  'ml.g4dn': 0.74,
  'ml.g5': 1.41,
  'ml.r5': 0.37,
};

async function getInstanceMonthlyCost(instanceType: string): Promise<PriceQuote> {
  try {
    const enabled = await getConfig('ENABLE_DYNAMIC_PRICING');
    if (enabled?.toLowerCase() === 'true') {
      try {
        const quote = await pricingService.quoteOnDemandPrice('AmazonSageMaker', instanceType, scanRegion());
        return { price: quote.price * 730, source: quote.source };
      } catch { /* fall through to static pricing */ }
    }
  } catch { /* SSM unavailable in test/offline environments */ }
  const family = instanceType.split('.').slice(0, 2).join('.');
  return legacyPrice((SM_INSTANCE_HOURLY[family] ?? 0.23) * 730);
}

async function getCwMetric(namespace: string, metricName: string, dimensions: Array<{ Name: string; Value: string }>, startTime: Date, endTime: Date): Promise<Datapoint[]> {
  try {
    const res = await cwClient.send(new GetMetricStatisticsCommand({
      Namespace: namespace,
      MetricName: metricName,
      Dimensions: dimensions,
      StartTime: startTime,
      EndTime: endTime,
      Period: 3600,
      Statistics: ['Average', 'Sum'],
    }));
    return res.Datapoints ?? [];
  } catch {
    return [];
  }
}

function avg(dp: Datapoint[]): number {
  if (!dp.length) return 0;
  return dp.reduce((s, d) => s + (d.Average ?? 0), 0) / dp.length;
}

function sumDp(dp: Datapoint[]): number {
  return dp.reduce((s, d) => s + (d.Sum ?? 0), 0);
}

export class SageMakerAnalyzer implements ServiceAnalyzer {
  serviceName = 'SageMaker';
  version = '2.0.0';
  enabled = true;
  priority = 9;

  async analyze(): Promise<ServiceAnalysisResult> {
    logger.info('Analyzing SageMaker resources...');
    const startTime = Date.now();
    try {
      const [notebooks, endpoints, trainingJobs, processingJobs, domains, pipelines] = await Promise.all([
        this.getAllNotebooks(),
        this.getAllEndpoints(),
        this.getAllTrainingJobs(),
        this.getAllProcessingJobs(),
        this.getAllDomains(),
        this.getAllPipelines(),
      ]);

      const waste: WasteDetectionResult[] = [];
      const recommendations: RightSizingRecommendation[] = [];
      let totalCost = 0;
      const resourceCount = notebooks.length + endpoints.length + trainingJobs.length + processingJobs.length + domains.length + pipelines.length;

      // Notebooks
      for (const nb of notebooks) {
        if (!nb.NotebookInstanceName) continue;
        const [nbWaste, nbRecs, cost] = await this.analyzeNotebook(nb);
        waste.push(...nbWaste);
        recommendations.push(...nbRecs);
        totalCost += cost;
      }

      // Endpoints
      for (const ep of endpoints) {
        if (!ep.EndpointName) continue;
        const [epWaste, epRecs, cost] = await this.analyzeEndpoint(ep);
        waste.push(...epWaste);
        recommendations.push(...epRecs);
        totalCost += cost;
      }

      // Training jobs
      for (const job of trainingJobs) {
        const recs = this.analyzeTrainingJob(job);
        recommendations.push(...recs);
      }

      // Processing jobs
      for (const job of processingJobs) {
        const recs = this.analyzeProcessingJob(job);
        recommendations.push(...recs);
      }

      // Studio domains
      for (const domain of domains) {
        if (!domain.DomainId) continue;
        const domainWaste = await this.analyzeStudioDomain(domain.DomainId, domain.DomainName ?? domain.DomainId);
        if (domainWaste) waste.push(domainWaste);
      }

      // Pipelines
      for (const pipeline of pipelines) {
        if (!pipeline.PipelineName) continue;
        const pipelineWaste = await this.analyzePipeline(pipeline.PipelineName);
        if (pipelineWaste) waste.push(pipelineWaste);
      }

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount,
        totalMonthlyCost: totalCost,
        recommendations,
        wasteDetected: waste,
        metrics: { idleResources: waste.filter(w => w.wasteType === 'idle').length },
        analysisTime: Date.now() - startTime,
      };
    } catch (error) {
      logger.error('SageMaker analysis failed', error);
      return { serviceName: this.serviceName, analyzed: false, resourceCount: 0, totalMonthlyCost: 0, recommendations: [], wasteDetected: [], metrics: {}, analysisTime: Date.now() - startTime, error: error instanceof Error ? error.message : 'Unknown error' };
    }
  }

  async detectWaste(): Promise<WasteDetectionResult[]> {
    return (await this.analyze()).wasteDetected;
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    return (await this.analyze()).recommendations;
  }

  private async analyzeNotebook(nb: NotebookInstanceSummary): Promise<[WasteDetectionResult[], RightSizingRecommendation[], number]> {
    const waste: WasteDetectionResult[] = [];
    const recs: RightSizingRecommendation[] = [];
    const instanceType = nb.InstanceType ?? 'ml.t3.medium';
    const costQuote = await getInstanceMonthlyCost(instanceType);
    const cost = costQuote.price;

    const tags: Record<string, string> = {};
    try {
      const details = await smClient.send(new DescribeNotebookInstanceCommand({ NotebookInstanceName: nb.NotebookInstanceName! }));
      const tagList: Array<{ Key?: string; Value?: string }> = (details as unknown as { Tags?: Array<{ Key?: string; Value?: string }> }).Tags ?? [];
      tagList.forEach(t => { if (t.Key && t.Value) tags[t.Key] = t.Value; });
      // Describe* has no tags; when absent they stay unknown for the join fallback.
      recordIdentity({ id: nb.NotebookInstanceName, tags: (details as unknown as { Tags?: Array<{ Key?: string; Value?: string }> }).Tags });
      if (isExcludedByTags(tags)) return [waste, recs, 0];
    } catch { /* proceed without tags */ }

    // 1. Stopped notebook (EBS still billing)
    if (nb.NotebookInstanceStatus === 'Stopped') {
      waste.push({
        resourceId: nb.NotebookInstanceName!,
        resourceType: 'SageMaker Notebook Instance',
        wasteType: 'idle',
        severity: 'high',
        estimatedMonthlyCost: cost * 0.15, // EBS cost only when stopped
        priceSource: costQuote.source,
        description: `Stopped notebook instance ${instanceType} — EBS volume still incurring storage charges`,
        recommendation: 'Delete notebook instance if no longer needed. Take snapshot first if data needs preserving.',
        autoRemediable: false,
      });
      return [waste, recs, cost * 0.15];
    }

    // 2. Running but idle
    if (nb.NotebookInstanceStatus === 'InService') {
      const endTime = new Date();
      const windowStart = new Date(endTime.getTime() - 14 * 24 * 60 * 60 * 1000);
      const [cpu, mem] = await Promise.all([
        getCwMetric('/aws/sagemaker/NotebookInstances', 'CPUUtilization', [{ Name: 'NotebookInstanceName', Value: nb.NotebookInstanceName! }], windowStart, endTime),
        getCwMetric('/aws/sagemaker/NotebookInstances', 'MemoryUtilization', [{ Name: 'NotebookInstanceName', Value: nb.NotebookInstanceName! }], windowStart, endTime),
      ]);
      const avgCpu = avg(cpu);
      const avgMem = avg(mem);

      if (cpu.length > 0 && avgCpu < 5 && avgMem < 10) {
        waste.push({
          resourceId: nb.NotebookInstanceName!,
          resourceType: 'SageMaker Notebook Instance',
          wasteType: 'idle',
          severity: 'high',
          estimatedMonthlyCost: cost,
          priceSource: costQuote.source,
          description: `Idle running notebook: CPU ${avgCpu.toFixed(1)}%, memory ${avgMem.toFixed(1)}% over 14 days`,
          recommendation: 'Stop or delete notebook instance.',
          autoRemediable: false,
        });
      } else if (cpu.length > 0 && avgCpu < 20 && avgMem < 30) {
        // 3. Right-size
        recs.push({
          resourceId: nb.NotebookInstanceName!,
          resourceType: 'SageMaker Notebook Instance',
          currentConfiguration: instanceType,
          recommendedConfiguration: `Smaller instance type (CPU ${avgCpu.toFixed(1)}%, mem ${avgMem.toFixed(1)}% avg)`,
          estimatedMonthlySavings: cost * 0.4,
          priceSource: costQuote.source,
          confidence: 'medium',
          reasoning: `Low utilization: CPU ${avgCpu.toFixed(1)}%, memory ${avgMem.toFixed(1)}%. Consider downsizing to a smaller instance type.`,
        });
      }
    }

    return [waste, recs, cost];
  }

  private async analyzeEndpoint(ep: EndpointSummary): Promise<[WasteDetectionResult[], RightSizingRecommendation[], number]> {
    const waste: WasteDetectionResult[] = [];
    const recs: RightSizingRecommendation[] = [];
    let instanceType = 'ml.m5.large';
    let instanceCount = 1;
    let cost: number;
    let costQuote: PriceQuote;

    try {
      const details = await smClient.send(new DescribeEndpointCommand({ EndpointName: ep.EndpointName! }));
      const tags: Record<string, string> = {};
      const detailsAny = details as unknown as { Tags?: Array<{ Key?: string; Value?: string }>; ProductionVariants?: Array<{ InstanceType?: string; CurrentInstanceCount?: number }> };
      (detailsAny.Tags ?? []).forEach((t: { Key?: string; Value?: string }) => { if (t.Key && t.Value) tags[t.Key] = t.Value; });
      recordIdentity({ id: ep.EndpointName, tags: detailsAny.Tags });
      if (isExcludedByTags(tags)) return [waste, recs, 0];

      const config = detailsAny.ProductionVariants?.[0];
      instanceType = config?.InstanceType ?? 'ml.m5.large';
      instanceCount = config?.CurrentInstanceCount ?? 1;
      costQuote = await getInstanceMonthlyCost(instanceType);
      cost = costQuote.price * instanceCount;
    } catch {
      costQuote = await getInstanceMonthlyCost(instanceType);
      cost = costQuote.price;
    }

    const endTime = new Date();
    const windowStart = new Date(endTime.getTime() - 14 * 24 * 60 * 60 * 1000);

    const [invocations, cpu] = await Promise.all([
      getCwMetric('AWS/SageMaker', 'Invocations', [{ Name: 'EndpointName', Value: ep.EndpointName! }], windowStart, endTime),
      getCwMetric('AWS/SageMaker', 'CPUUtilization', [{ Name: 'EndpointName', Value: ep.EndpointName! }], windowStart, endTime),
    ]);

    const totalInvocations = sumDp(invocations);
    const avgCpu = avg(cpu);
    const dailyInvocations = totalInvocations / 14;

    // 4. Zero invocations
    if (totalInvocations === 0) {
      waste.push({
        resourceId: ep.EndpointName!,
        resourceType: 'SageMaker Endpoint',
        wasteType: 'idle',
        severity: 'high',
        estimatedMonthlyCost: cost,
        priceSource: costQuote.source,
        description: `No invocations in 14 days on ${instanceType}`,
        recommendation: 'Delete endpoint if model serving is no longer needed.',
        autoRemediable: false,
      });
      return [waste, recs, cost];
    }

    // 5. Near-idle endpoint
    if (dailyInvocations < 10) {
      waste.push({
        resourceId: ep.EndpointName!,
        resourceType: 'SageMaker Endpoint',
        wasteType: 'idle',
        severity: 'medium',
        estimatedMonthlyCost: cost,
        priceSource: costQuote.source,
        description: `Very low endpoint traffic: ${dailyInvocations.toFixed(1)} invocations/day`,
        recommendation: 'Consider serverless inference or deleting endpoint.',
        autoRemediable: false,
      });
    }

    // 6. Oversized endpoint
    if (cpu.length > 0 && avgCpu < 20) {
      recs.push({
        resourceId: ep.EndpointName!,
        resourceType: 'SageMaker Endpoint',
        currentConfiguration: instanceType,
        recommendedConfiguration: `Smaller instance type (CPU avg ${avgCpu.toFixed(1)}%)`,
        estimatedMonthlySavings: cost * 0.4,
        priceSource: costQuote.source,
        confidence: 'medium',
        reasoning: `Endpoint CPU at ${avgCpu.toFixed(1)}% avg. Downsize to smaller instance type to reduce cost.`,
      });
    }

    // Detection 7: Missing auto-scaling on fixed multi-instance endpoint with real traffic
    if (totalInvocations > 0 && dailyInvocations >= 10 && instanceCount > 1) {
      recs.push({
        resourceId: ep.EndpointName!,
        resourceType: 'SageMaker Endpoint',
        currentConfiguration: `Fixed ${instanceCount} instances on ${instanceType}`,
        recommendedConfiguration: 'Enable Application Auto Scaling with min/max instance bounds',
        estimatedMonthlySavings: cost * 0.25,
        priceSource: costQuote.source,
        confidence: 'medium',
        reasoning: `Endpoint has ${instanceCount} fixed instances with real traffic (${dailyInvocations.toFixed(1)} invocations/day). Auto-scaling could reduce cost during low-traffic periods while handling spikes.`,
      });
    }

    return [waste, recs, cost];
  }

  private analyzeTrainingJob(job: TrainingJobSummary): RightSizingRecommendation[] {
    if (!job.TrainingJobName) return [];
    const recs: RightSizingRecommendation[] = [];

    // Detection 8: Spot opportunity for all training jobs
    recs.push({
      resourceId: job.TrainingJobName,
      resourceType: 'SageMaker Training Job',
      currentConfiguration: `On-demand training: ${job.TrainingJobStatus}`,
      recommendedConfiguration: 'Managed Spot Training (up to 90% cost reduction)',
      estimatedMonthlySavings: 0,
      confidence: 'medium',
      reasoning: `Training job ${job.TrainingJobName} — switching to Managed Spot Training can reduce training costs up to 90%. Use spot checkpointing to handle interruptions.`,
    });

    // Detection 9: Repeated failures on large/expensive instances
    if (job.TrainingJobStatus === 'Failed') {
      const trainingJobName = job.TrainingJobName;
      recs.push({
        resourceId: trainingJobName,
        resourceType: 'SageMaker Training Job',
        currentConfiguration: `Failed training job`,
        recommendedConfiguration: 'Debug with smaller instance first; fix before re-running on ml.p3/ml.p4',
        estimatedMonthlySavings: 0,
        confidence: 'medium',
        reasoning: `Failed training job ${trainingJobName} — if this is a recurring pattern on expensive ml.p3/ml.p4 instances, wasted compute adds up quickly. Debug on smaller instances (ml.m5) before scaling up.`,
      });
    }

    return recs;
  }

  private analyzeProcessingJob(job: ProcessingJobSummary): RightSizingRecommendation[] {
    if (!job.ProcessingJobName) return [];
    return [{
      resourceId: job.ProcessingJobName,
      resourceType: 'SageMaker Processing Job',
      currentConfiguration: `Processing job: ${job.ProcessingJobStatus}`,
      recommendedConfiguration: 'Review instance type and use Spot if fault-tolerant',
      estimatedMonthlySavings: 0,
      confidence: 'low',
      reasoning: `Processing job ${job.ProcessingJobName} — review instance type for right-sizing and consider Spot instances for fault-tolerant processing workloads.`,
    }];
  }

  private async analyzeStudioDomain(domainId: string, domainName: string): Promise<WasteDetectionResult | null> {
    try {
      const res = await smClient.send(new ListAppsCommand({ DomainIdEquals: domainId }));
      const apps = res.Apps ?? [];
      const activeApps = apps.filter(a => a.Status === 'InService');
      if (apps.length > 0 && activeApps.length === 0) {
        return {
          resourceId: domainId,
          resourceType: 'SageMaker Studio Domain',
          wasteType: 'idle',
          severity: 'low',
          estimatedMonthlyCost: 0,
          description: `Studio domain ${domainName} has no active apps (all deleted or failed)`,
          recommendation: 'Review whether Studio domain is still needed. Delete idle apps to stop charges.',
          autoRemediable: false,
        };
      }
    } catch { /* ListApps may not be available in all regions */ }
    return null;
  }

  private async analyzePipeline(pipelineName: string): Promise<WasteDetectionResult | null> {
    try {
      const res = await smClient.send(new ListPipelineExecutionsCommand({
        PipelineName: pipelineName,
        MaxResults: 5,
      }));
      const executions = res.PipelineExecutionSummaries ?? [];
      if (executions.length === 0) return null;
      // Sort descending by StartTime to get most recent
      const sorted = executions
        .filter(e => e.StartTime)
        .sort((a, b) => new Date(b.StartTime!).getTime() - new Date(a.StartTime!).getTime());
      const lastExecution = sorted[0];
      if (lastExecution?.PipelineExecutionStatus === 'Failed') {
        return {
          resourceId: pipelineName,
          resourceType: 'SageMaker Pipeline',
          wasteType: 'unused',
          severity: 'medium',
          estimatedMonthlyCost: 0,
          description: `Pipeline ${pipelineName} last execution status: Failed`,
          recommendation: 'Investigate pipeline failures to avoid repeated wasted compute on failed runs.',
          autoRemediable: false,
        };
      }
    } catch { /* ignore */ }
    return null;
  }

  private async getAllNotebooks(): Promise<NotebookInstanceSummary[]> {
    const results: NotebookInstanceSummary[] = [];
    let nextToken: string | undefined;
    do {
      const res = await smClient.send(new ListNotebookInstancesCommand({ NextToken: nextToken, MaxResults: 100 }));
      results.push(...(res.NotebookInstances ?? []));
      nextToken = res.NextToken;
    } while (nextToken);
    return results;
  }

  private async getAllEndpoints(): Promise<EndpointSummary[]> {
    const results: EndpointSummary[] = [];
    let nextToken: string | undefined;
    do {
      const res = await smClient.send(new ListEndpointsCommand({ NextToken: nextToken, MaxResults: 100 }));
      results.push(...(res.Endpoints ?? []));
      nextToken = res.NextToken;
    } while (nextToken);
    return results;
  }

  private async getAllTrainingJobs(): Promise<TrainingJobSummary[]> {
    const results: TrainingJobSummary[] = [];
    let nextToken: string | undefined;
    do {
      const res = await smClient.send(new ListTrainingJobsCommand({ NextToken: nextToken, MaxResults: 100 }));
      results.push(...(res.TrainingJobSummaries ?? []));
      nextToken = res.NextToken;
    } while (nextToken);
    return results;
  }

  private async getAllProcessingJobs(): Promise<ProcessingJobSummary[]> {
    const results: ProcessingJobSummary[] = [];
    let nextToken: string | undefined;
    do {
      const res = await smClient.send(new ListProcessingJobsCommand({ NextToken: nextToken, MaxResults: 100 }));
      results.push(...(res.ProcessingJobSummaries ?? []));
      nextToken = res.NextToken;
    } while (nextToken);
    return results;
  }

  private async getAllDomains(): Promise<Array<{ DomainId?: string; DomainName?: string }>> {
    const results: Array<{ DomainId?: string; DomainName?: string }> = [];
    let nextToken: string | undefined;
    do {
      const res = await smClient.send(new ListDomainsCommand({ NextToken: nextToken, MaxResults: 100 }));
      results.push(...((res as unknown as { Domains?: Array<{ DomainId?: string; DomainName?: string }> }).Domains ?? []));
      nextToken = (res as unknown as { NextToken?: string }).NextToken;
    } while (nextToken);
    return results;
  }

  private async getAllPipelines(): Promise<Array<{ PipelineName?: string }>> {
    const results: Array<{ PipelineName?: string }> = [];
    let nextToken: string | undefined;
    do {
      const res = await smClient.send(new ListPipelinesCommand({ NextToken: nextToken, MaxResults: 100 }));
      results.push(...((res as unknown as { PipelineSummaries?: Array<{ PipelineName?: string }> }).PipelineSummaries ?? []));
      nextToken = (res as unknown as { NextToken?: string }).NextToken;
    } while (nextToken);
    return results;
  }
}
