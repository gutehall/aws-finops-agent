import {
  EKSClient,
  ListClustersCommand,
  DescribeClusterCommand,
  ListNodegroupsCommand,
  DescribeNodegroupCommand,
  ListFargateProfilesCommand,
  DescribeFargateProfileCommand,
  type Cluster,
  type Nodegroup,
  type FargateProfile,
} from '@aws-sdk/client-eks';
import {
  EC2Client,
  DescribeSpotPriceHistoryCommand,
  type SpotPrice,
} from '@aws-sdk/client-ec2';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import { type OptimizationRecommendation } from '../../types/index.js';
import { AWSPricingService, getPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from '../../services/aws-pricing-service.js';
import { getConfig } from '../../config.js';
import { logger } from '../../utils/logger.js';
import { regionalClient, scanRegion } from '../../aws/scan-scope.js';
import { isExcluded, recordIdentity } from '../../identity.js';

const eksClient = regionalClient(EKSClient);
const ec2Client = regionalClient(EC2Client);
const cloudwatchClient = regionalClient(CloudWatchClient);
const pricingService = getPricingService();

// EKS pricing: $0.10 per hour per cluster + EC2/node costs
const EKS_CLUSTER_HOURLY = 0.10;
const EKS_CLUSTER_MONTHLY = EKS_CLUSTER_HOURLY * 730;

// Fargate pricing per vCPU-hour and GB-hour (fallback)
const FARGATE_VCPU_PER_HOUR = 0.04048;
const FARGATE_MEMORY_GB_PER_HOUR = 0.004445;

// Instance type pod capacity lookup (ENI-based calculations)
// Format: instanceType -> max pods
const INSTANCE_POD_CAPACITY: Record<string, number> = {
  // t3 family
  't3.nano': 4, 't3.micro': 4, 't3.small': 11, 't3.medium': 17, 't3.large': 35, 't3.xlarge': 58, 't3.2xlarge': 58,
  // t4g family (Graviton)
  't4g.nano': 4, 't4g.micro': 4, 't4g.small': 11, 't4g.medium': 17, 't4g.large': 35, 't4g.xlarge': 58, 't4g.2xlarge': 58,
  // m5 family
  'm5.large': 29, 'm5.xlarge': 58, 'm5.2xlarge': 58, 'm5.4xlarge': 234, 'm5.8xlarge': 234, 'm5.12xlarge': 234, 'm5.16xlarge': 737, 'm5.24xlarge': 737,
  // m6i family
  'm6i.large': 29, 'm6i.xlarge': 58, 'm6i.2xlarge': 58, 'm6i.4xlarge': 234, 'm6i.8xlarge': 234, 'm6i.12xlarge': 234, 'm6i.16xlarge': 737, 'm6i.24xlarge': 737,
  // m7i family
  'm7i.large': 29, 'm7i.xlarge': 58, 'm7i.2xlarge': 58, 'm7i.4xlarge': 234, 'm7i.8xlarge': 234, 'm7i.12xlarge': 234, 'm7i.16xlarge': 737,
  // m7g family (Graviton3)
  'm7g.medium': 17, 'm7g.large': 29, 'm7g.xlarge': 58, 'm7g.2xlarge': 58, 'm7g.4xlarge': 234, 'm7g.8xlarge': 234, 'm7g.12xlarge': 234, 'm7g.16xlarge': 737,
  // c5 family
  'c5.large': 29, 'c5.xlarge': 58, 'c5.2xlarge': 58, 'c5.4xlarge': 234, 'c5.9xlarge': 234, 'c5.12xlarge': 234, 'c5.18xlarge': 737, 'c5.24xlarge': 737,
  // c6i family
  'c6i.large': 29, 'c6i.xlarge': 58, 'c6i.2xlarge': 58, 'c6i.4xlarge': 234, 'c6i.8xlarge': 234, 'c6i.12xlarge': 234, 'c6i.16xlarge': 737, 'c6i.24xlarge': 737,
  // c7i family
  'c7i.large': 29, 'c7i.xlarge': 58, 'c7i.2xlarge': 58, 'c7i.4xlarge': 234, 'c7i.8xlarge': 234, 'c7i.12xlarge': 234, 'c7i.16xlarge': 737,
  // c7g family (Graviton3)
  'c7g.medium': 17, 'c7g.large': 29, 'c7g.xlarge': 58, 'c7g.2xlarge': 58, 'c7g.4xlarge': 234, 'c7g.8xlarge': 234, 'c7g.12xlarge': 234, 'c7g.16xlarge': 737,
  // r5 family
  'r5.large': 29, 'r5.xlarge': 58, 'r5.2xlarge': 58, 'r5.4xlarge': 234, 'r5.8xlarge': 234, 'r5.12xlarge': 234, 'r5.16xlarge': 737, 'r5.24xlarge': 737,
  // r6i family
  'r6i.large': 29, 'r6i.xlarge': 58, 'r6i.2xlarge': 58, 'r6i.4xlarge': 234, 'r6i.8xlarge': 234, 'r6i.12xlarge': 234, 'r6i.16xlarge': 737, 'r6i.24xlarge': 737,
  // r7g family (Graviton3)
  'r7g.medium': 17, 'r7g.large': 29, 'r7g.xlarge': 58, 'r7g.2xlarge': 58, 'r7g.4xlarge': 234, 'r7g.8xlarge': 234, 'r7g.12xlarge': 234, 'r7g.16xlarge': 737,
};

// Alternative instance types for rightsizing recommendations
interface InstanceAlternative {
  family: string;
  type: string;
  vCPU: number;
  memoryGB: number;
  architecture: 'x86_64' | 'arm64';
}

const INSTANCE_ALTERNATIVES: Record<string, InstanceAlternative[]> = {
  'compute-optimized': [
    { family: 'c6i', type: 'c6i.large', vCPU: 2, memoryGB: 4, architecture: 'x86_64' },
    { family: 'c6i', type: 'c6i.xlarge', vCPU: 4, memoryGB: 8, architecture: 'x86_64' },
    { family: 'c6i', type: 'c6i.2xlarge', vCPU: 8, memoryGB: 16, architecture: 'x86_64' },
    { family: 'c7g', type: 'c7g.large', vCPU: 2, memoryGB: 4, architecture: 'arm64' },
    { family: 'c7g', type: 'c7g.xlarge', vCPU: 4, memoryGB: 8, architecture: 'arm64' },
    { family: 'c7g', type: 'c7g.2xlarge', vCPU: 8, memoryGB: 16, architecture: 'arm64' },
  ],
  'general-purpose': [
    { family: 'm6i', type: 'm6i.large', vCPU: 2, memoryGB: 8, architecture: 'x86_64' },
    { family: 'm6i', type: 'm6i.xlarge', vCPU: 4, memoryGB: 16, architecture: 'x86_64' },
    { family: 'm6i', type: 'm6i.2xlarge', vCPU: 8, memoryGB: 32, architecture: 'x86_64' },
    { family: 'm7g', type: 'm7g.large', vCPU: 2, memoryGB: 8, architecture: 'arm64' },
    { family: 'm7g', type: 'm7g.xlarge', vCPU: 4, memoryGB: 16, architecture: 'arm64' },
    { family: 'm7g', type: 'm7g.2xlarge', vCPU: 8, memoryGB: 32, architecture: 'arm64' },
  ],
  'memory-optimized': [
    { family: 'r6i', type: 'r6i.large', vCPU: 2, memoryGB: 16, architecture: 'x86_64' },
    { family: 'r6i', type: 'r6i.xlarge', vCPU: 4, memoryGB: 32, architecture: 'x86_64' },
    { family: 'r6i', type: 'r6i.2xlarge', vCPU: 8, memoryGB: 64, architecture: 'x86_64' },
    { family: 'r7g', type: 'r7g.large', vCPU: 2, memoryGB: 16, architecture: 'arm64' },
    { family: 'r7g', type: 'r7g.xlarge', vCPU: 4, memoryGB: 32, architecture: 'arm64' },
    { family: 'r7g', type: 'r7g.2xlarge', vCPU: 8, memoryGB: 64, architecture: 'arm64' },
  ],
};

interface ClusterAnalysisData {
  cluster: Cluster;
  avgCpu: number;
  avgMemory: number;
  totalNodes: number;
  totalMonthlyCost: number;
  nodegroups: Nodegroup[];
  fargateProfiles: FargateProfile[];
}

export async function analyzeEKSClusters(): Promise<OptimizationRecommendation[]> {
try {
    const clusters = await getAllEKSClusters();
const recommendations: OptimizationRecommendation[] = [];
    const clusterAnalysisData: ClusterAnalysisData[] = [];

    for (const cluster of clusters) {
      if (!cluster.name) continue;

      try {
        const { recommendations: clusterRecommendations, analysisData } = await analyzeEKSCluster(cluster);
        recommendations.push(...clusterRecommendations);
        if (analysisData) {
          clusterAnalysisData.push(analysisData);
        }
      } catch (error) {
        logger.error(`Error analyzing EKS cluster ${cluster.name}`, error);
      }
    }

    // Perform cluster consolidation analysis across all clusters
    if (clusterAnalysisData.length > 1) {
      const consolidationRecommendations = await generateClusterConsolidationRecommendations(clusterAnalysisData);
      recommendations.push(...consolidationRecommendations);
    }

    return recommendations;
  } catch (error) {
    logger.error('EKS analysis failed', error);
    throw error;
  }
}

async function getAllEKSClusters(): Promise<Cluster[]> {
  const clusters: Cluster[] = [];
  let nextToken: string | undefined;

  do {
    const listCommand = new ListClustersCommand({
      nextToken,
      maxResults: 100,
    });

    const response = await eksClient.send(listCommand);

    if (response.clusters) {
      for (const clusterName of response.clusters) {
        try {
          const describeCommand = new DescribeClusterCommand({ name: clusterName });
          const describeResponse = await eksClient.send(describeCommand);

          if (describeResponse.cluster) {
            clusters.push(describeResponse.cluster);
          }
        } catch (error) {
          logger.warn(`Error describing cluster ${clusterName}`, error);
        }
      }
    }

    nextToken = response.nextToken;
  } while (nextToken);

  return clusters;
}

async function analyzeEKSCluster(cluster: Cluster): Promise<{
  recommendations: OptimizationRecommendation[];
  analysisData: ClusterAnalysisData | null
}> {
  if (!cluster.name || !cluster.arn) return { recommendations: [], analysisData: null };

  const recommendations: OptimizationRecommendation[] = [];

  // Check for exclusion tags
  const tags = cluster.tags || {};
  recordIdentity({ id: cluster.name, tags });
  if (isExcluded(tags)) {
return { recommendations: [], analysisData: null };
  }

  // Get nodegroups and Fargate profiles
  const nodegroups = await getAllNodegroups(cluster.name);
  const fargateProfiles = await getAllFargateProfiles(cluster.name);
// Calculate cluster cost (base cost + node costs)
  const clusterBaseCost = EKS_CLUSTER_MONTHLY;
  let totalNodeCost = 0;
  let totalNodes = 0;
  const region = scanRegion();
  const nodegroupDetails: Array<{
    name: string;
    instanceType: string;
    nodeCount: number;
    monthlyCost: number;
    priceSource: PriceSource;
    minSize: number;
    maxSize: number;
    desiredSize: number;
  }> = [];
  const nodeQuotes: PriceQuote[] = [];

  for (const nodegroup of nodegroups) {
    if (nodegroup.scalingConfig) {
      const desiredSize = nodegroup.scalingConfig.desiredSize || 0;
      const minSize = nodegroup.scalingConfig.minSize || 0;
      const maxSize = nodegroup.scalingConfig.maxSize || 0;
      const instanceType = nodegroup.instanceTypes?.[0] || 'unknown';

      // Get actual EC2 pricing for the instance type
      let nodeQuote: PriceQuote;
      if (instanceType !== 'unknown') {
        try {
          const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
          const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

          if (useDynamicPricing) {
            nodeQuote = await pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region);
} else {
            // Fallback to estimated pricing
            nodeQuote = legacyPrice(50); // Rough estimate
          }
        } catch (error) {
          logger.warn(`Failed to get pricing for ${instanceType}, using estimate`, error);
          nodeQuote = legacyPrice(50); // Fallback estimate
        }
      } else {
        nodeQuote = legacyPrice(50); // Default estimate
      }

      const nodeMonthlyCost = nodeQuote.price;
      nodeQuotes.push(nodeQuote);
      const nodegroupCost = desiredSize * nodeMonthlyCost;
      totalNodeCost += nodegroupCost;
      totalNodes += desiredSize;

      nodegroupDetails.push({
        name: nodegroup.nodegroupName || 'unknown',
        instanceType,
        nodeCount: desiredSize,
        monthlyCost: nodegroupCost,
        priceSource: nodeQuote.source,
        minSize,
        maxSize,
        desiredSize,
      });
    }
  }

  const totalMonthlyCost = clusterBaseCost + totalNodeCost;

  // Get cluster metrics (enhanced with pod and node-level data)
  const endTime = new Date();
  const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

  const cpuMetrics = await getEKSMetrics(cluster.name, 'CPUUtilization', startTime, endTime);
  const memoryMetrics = await getEKSMetrics(cluster.name, 'MemoryUtilization', startTime, endTime);

  const avgCpu = calculateAverage(cpuMetrics);
  const avgMemory = calculateAverage(memoryMetrics);

  // Get enhanced metrics for pod density and node-level analysis
  const podMetrics = await getEKSMetrics(cluster.name, 'pod_cpu_utilization', startTime, endTime);
  const nodeCpuMetrics = await getEKSMetrics(cluster.name, 'node_cpu_utilization', startTime, endTime);
  const nodeMemoryMetrics = await getEKSMetrics(cluster.name, 'node_memory_utilization', startTime, endTime);

  // Store analysis data for consolidation analysis
  const analysisData: ClusterAnalysisData = {
    cluster,
    avgCpu,
    avgMemory,
    totalNodes,
    totalMonthlyCost,
    nodegroups,
    fargateProfiles,
  };

  // Check for idle cluster
  if (totalNodes === 0 || (avgCpu < 5 && avgMemory < 5)) {
    recommendations.push({
      resourceId: cluster.name,
      resourceType: 'EKS',
      currentConfiguration: {
        clusterName: cluster.name,
        nodegroups: nodegroups.length,
        fargateProfiles: fargateProfiles.length,
        totalNodes,
        monthlyCost: totalMonthlyCost,
        avgCpuUtilization: avgCpu.toFixed(2) + '%',
        avgMemoryUtilization: avgMemory.toFixed(2) + '%',
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: totalMonthlyCost,
      priceSource: 'legacy-table', // includes the embedded EKS_CLUSTER_MONTHLY fee
      confidence: 'HIGH',
      actionType: 'TERMINATE',
      reasoning: `EKS cluster has ${totalNodes} nodes with very low utilization (CPU: ${avgCpu.toFixed(2)}%, Memory: ${avgMemory.toFixed(2)}%). Consider terminating if no longer needed.`,
      autoExecutable: false,
      tags: tags,
    });
  }

  // Check for oversized cluster with sophisticated right-sizing
  if (avgCpu < 30 && avgMemory < 30 && totalNodes > 0) {
    // Calculate optimal node count based on utilization
    const cpuBasedNodes = Math.ceil(totalNodes * (avgCpu / 100) * 1.2); // 20% headroom
    const memoryBasedNodes = Math.ceil(totalNodes * (avgMemory / 100) * 1.2);
    const recommendedNodes = Math.max(1, Math.max(cpuBasedNodes, memoryBasedNodes));

    // Calculate actual savings using real pricing
    const avgNodeCost = totalNodes > 0 ? totalNodeCost / totalNodes : 0;
    const recommendedNodeCost = recommendedNodes * avgNodeCost;
    const savings = totalNodeCost - recommendedNodeCost;

    if (savings > 10 && recommendedNodes < totalNodes) {
      recommendations.push({
        resourceId: cluster.name,
        resourceType: 'EKS',
        currentConfiguration: {
          totalNodes,
          avgCpuUtilization: avgCpu.toFixed(2) + '%',
          avgMemoryUtilization: avgMemory.toFixed(2) + '%',
          monthlyCost: totalMonthlyCost,
        },
        recommendedConfiguration: {
          totalNodes: recommendedNodes,
          estimatedMonthlyCost: clusterBaseCost + recommendedNodeCost,
        },
        estimatedMonthlySavings: savings,
        priceSource: combinedSource(...nodeQuotes),
        confidence: avgCpu < 20 && avgMemory < 20 ? 'HIGH' : 'MEDIUM',
        actionType: 'SCALE',
        reasoning: `EKS cluster is oversized with low utilization (CPU: ${avgCpu.toFixed(2)}%, Memory: ${avgMemory.toFixed(2)}%). Right-sizing from ${totalNodes} to ${recommendedNodes} nodes would save $${savings.toFixed(2)}/month.`,
        autoExecutable: false,
        tags: tags,
      });
    }
  }

  // Fargate vs EC2 cost comparison
  if (fargateProfiles.length > 0 && nodegroups.length > 0) {
    const fargateRecommendations = await analyzeFargateVsEC2(
      cluster.name,
      nodegroups,
      fargateProfiles,
      avgCpu,
      avgMemory,
      tags
    );
    recommendations.push(...fargateRecommendations);
  }

  // Cluster Autoscaler analysis
  const autoscalerRecommendations = await analyzeClusterAutoscaler(
    cluster.name,
    nodegroups,
    nodegroupDetails,
    tags
  );
  recommendations.push(...autoscalerRecommendations);

  // Pod density optimization
  const podDensityRecommendations = await analyzePodDensity(
    cluster.name,
    nodegroups,
    nodegroupDetails,
    podMetrics,
    tags
  );
  recommendations.push(...podDensityRecommendations);

  // Add spot instance recommendations for cost savings
  for (const nodegroupDetail of nodegroupDetails) {
    if (nodegroupDetail.nodeCount > 0 && nodegroupDetail.instanceType !== 'unknown') {
      try {
        const spotSavings = await calculateSpotInstanceSavings(nodegroupDetail.instanceType, region, nodegroupDetail.nodeCount);
        if (spotSavings.savingsPercentage > 30 && spotSavings.monthlySavings > 20) {
          recommendations.push({
            resourceId: `${cluster.name}/${nodegroupDetail.instanceType}`,
            resourceType: 'EKS',
            currentConfiguration: {
              instanceType: nodegroupDetail.instanceType,
              nodeCount: nodegroupDetail.nodeCount,
              launchType: 'On-Demand',
              monthlyCost: nodegroupDetail.monthlyCost,
            },
            recommendedConfiguration: {
              launchType: 'Spot',
              estimatedMonthlyCost: nodegroupDetail.monthlyCost - spotSavings.monthlySavings,
            },
            estimatedMonthlySavings: spotSavings.monthlySavings,
            priceSource: spotSavings.priceSource,
            confidence: spotSavings.interruptionRate < 5 ? 'HIGH' : 'MEDIUM',
            actionType: 'MODIFY',
            reasoning: `Consider using Spot instances for ${nodegroupDetail.instanceType} nodes. Estimated ${spotSavings.savingsPercentage.toFixed(1)}% savings ($${spotSavings.monthlySavings.toFixed(2)}/month) with ${spotSavings.interruptionRate.toFixed(1)}% interruption rate. Suitable for fault-tolerant workloads.`,
            autoExecutable: false,
            tags: tags,
          });
        }
      } catch (error) {
        logger.warn(`Error calculating spot savings for ${nodegroupDetail.instanceType}`, error);
      }
    }
  }

  // Analyze individual nodegroups with enhanced rightsizing
  for (const nodegroup of nodegroups) {
    if (!nodegroup.nodegroupName) continue;

    const nodegroupRecommendations = await analyzeNodegroup(
      cluster.name,
      nodegroup,
      avgCpu,
      avgMemory,
      tags
    );
    recommendations.push(...nodegroupRecommendations);
  }

  return { recommendations, analysisData };
}

async function getAllNodegroups(clusterName: string): Promise<Nodegroup[]> {
  const nodegroups: Nodegroup[] = [];
  let nextToken: string | undefined;

  do {
    const listCommand = new ListNodegroupsCommand({
      clusterName,
      nextToken,
      maxResults: 100,
    });

    const response = await eksClient.send(listCommand);

    if (response.nodegroups) {
      for (const nodegroupName of response.nodegroups) {
        try {
          const describeCommand = new DescribeNodegroupCommand({
            clusterName,
            nodegroupName,
          });
          const describeResponse = await eksClient.send(describeCommand);

          if (describeResponse.nodegroup) {
            nodegroups.push(describeResponse.nodegroup);
          }
        } catch (error) {
          logger.warn(`Error describing nodegroup ${nodegroupName}`, error);
        }
      }
    }

    nextToken = response.nextToken;
  } while (nextToken);

  return nodegroups;
}

/**
 * Get all Fargate profiles for a cluster
 */
async function getAllFargateProfiles(clusterName: string): Promise<FargateProfile[]> {
  const profiles: FargateProfile[] = [];
  let nextToken: string | undefined;

  try {
    do {
      const listCommand = new ListFargateProfilesCommand({
        clusterName,
        nextToken,
        maxResults: 100,
      });

      const response = await eksClient.send(listCommand);

      if (response.fargateProfileNames) {
        for (const profileName of response.fargateProfileNames) {
          try {
            const describeCommand = new DescribeFargateProfileCommand({
              clusterName,
              fargateProfileName: profileName,
            });
            const describeResponse = await eksClient.send(describeCommand);

            if (describeResponse.fargateProfile) {
              profiles.push(describeResponse.fargateProfile);
            }
          } catch (error) {
            logger.warn(`Error describing Fargate profile ${profileName}`, error);
          }
        }
      }

      nextToken = response.nextToken;
    } while (nextToken);
  } catch (error) {
    // Cluster might not have Fargate profiles enabled
}

  return profiles;
}

/**
 * Analyze Fargate vs EC2 cost comparison
 */
async function analyzeFargateVsEC2(
  clusterName: string,
  nodegroups: Nodegroup[],
  fargateProfiles: FargateProfile[],
  avgCpu: number,
  avgMemory: number,
  clusterTags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
  const recommendations: OptimizationRecommendation[] = [];
  const region = scanRegion();

  try {
    // Get Fargate pricing
    const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
    const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

    let fargateVcpuPrice = FARGATE_VCPU_PER_HOUR;
    let fargateMemoryPrice = FARGATE_MEMORY_GB_PER_HOUR;
    const quotes: PriceQuote[] = [legacyPrice(fargateVcpuPrice), legacyPrice(fargateMemoryPrice)];

    if (useDynamicPricing) {
      try {
        const vcpuQuote = await pricingService.quoteOnDemandPrice('AmazonECS', 'Fargate-vCPU-Hours:perCPU', region);
        const memoryQuote = await pricingService.quoteOnDemandPrice('AmazonECS', 'Fargate-GB-Hours:perGB', region);
        fargateVcpuPrice = vcpuQuote.price;
        fargateMemoryPrice = memoryQuote.price;
        quotes.splice(0, 2, vcpuQuote, memoryQuote);
      } catch (error) {
        logger.warn('Failed to get Fargate pricing, using fallback', error);
      }
    }

    // Estimate typical Fargate pod (0.25 vCPU, 0.5 GB)
    const typicalFargatePodHourlyCost = (0.25 * fargateVcpuPrice) + (0.5 * fargateMemoryPrice);
    const typicalFargatePodMonthlyCost = typicalFargatePodHourlyCost * 730;

    // Calculate EC2 cost per pod based on node utilization
    let totalEC2NodeCost = 0;
    let totalNodes = 0;

    for (const nodegroup of nodegroups) {
      if (nodegroup.scalingConfig) {
        const desiredSize = nodegroup.scalingConfig.desiredSize || 0;
        const instanceType = nodegroup.instanceTypes?.[0] || 'unknown';

        if (instanceType !== 'unknown' && desiredSize > 0) {
          try {
            const nodeQuote = useDynamicPricing
              ? await pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region)
              : legacyPrice(50);
            const nodeCost = nodeQuote.price;
            quotes.push(nodeQuote);
            totalEC2NodeCost += nodeCost * desiredSize;
            totalNodes += desiredSize;
          } catch (error) {
            logger.warn(`Failed to get pricing for ${instanceType}`, error);
          }
        }
      }
    }

    // Estimate pods per node (assuming 70% pod density utilization)
    const avgPodsPerNode = 20; // Conservative estimate
    const totalEstimatedPods = totalNodes * avgPodsPerNode * 0.7;
    const ec2CostPerPod = totalEstimatedPods > 0 ? totalEC2NodeCost / totalEstimatedPods : 0;

    // Compare costs
    if (ec2CostPerPod > 0 && totalEstimatedPods > 10) {
      const costDifference = typicalFargatePodMonthlyCost - ec2CostPerPod;
      const costDifferencePercentage = (costDifference / typicalFargatePodMonthlyCost) * 100;

      // Recommend EC2 if Fargate is significantly more expensive (>20%)
      if (costDifferencePercentage > 20 && fargateProfiles.length > 0) {
        const potentialSavings = costDifference * totalEstimatedPods;
        recommendations.push({
          resourceId: `${clusterName}/fargate-profiles`,
          resourceType: 'EKS',
          currentConfiguration: {
            fargateProfiles: fargateProfiles.length,
            estimatedPods: totalEstimatedPods,
            costPerPodMonthly: typicalFargatePodMonthlyCost.toFixed(4),
            launchType: 'Fargate',
          },
          recommendedConfiguration: {
            launchType: 'EC2 Node Groups',
            estimatedCostPerPodMonthly: ec2CostPerPod.toFixed(4),
            reasoning: 'EC2 node groups offer better cost efficiency for long-running workloads',
          },
          estimatedMonthlySavings: Math.max(0, potentialSavings),
          priceSource: combinedSource(...quotes),
          confidence: 'MEDIUM',
          actionType: 'MODIFY',
          reasoning: `Fargate costs approximately $${typicalFargatePodMonthlyCost.toFixed(4)}/pod/month vs EC2 at $${ec2CostPerPod.toFixed(4)}/pod/month (${Math.abs(costDifferencePercentage).toFixed(1)}% more expensive). For ${totalEstimatedPods.toFixed(0)} estimated pods running continuously, migrating to EC2 node groups could save $${potentialSavings.toFixed(2)}/month. Fargate is better suited for sporadic, batch, or highly variable workloads.`,
          autoExecutable: false,
          tags: clusterTags,
        });
      }

      // Recommend Fargate if EC2 is significantly more expensive (>30% for long-running)
      if (costDifferencePercentage < -30 && fargateProfiles.length === 0 && totalNodes > 0) {
        const potentialSavings = Math.abs(costDifference * totalEstimatedPods);
        recommendations.push({
          resourceId: `${clusterName}/ec2-nodegroups`,
          resourceType: 'EKS',
          currentConfiguration: {
            nodeGroups: nodegroups.length,
            totalNodes,
            estimatedPods: totalEstimatedPods,
            costPerPodMonthly: ec2CostPerPod.toFixed(4),
            launchType: 'EC2',
          },
          recommendedConfiguration: {
            launchType: 'Fargate for variable workloads',
            estimatedCostPerPodMonthly: typicalFargatePodMonthlyCost.toFixed(4),
          },
          estimatedMonthlySavings: 0, // Consider operational benefits
          confidence: 'LOW',
          actionType: 'MODIFY',
          reasoning: `Consider Fargate for workloads with variable or sporadic usage patterns. While per-pod cost is higher ($${typicalFargatePodMonthlyCost.toFixed(4)} vs $${ec2CostPerPod.toFixed(4)}), Fargate eliminates node management overhead and scales to zero. Best for: batch jobs, CI/CD pipelines, and microservices with unpredictable traffic. Not recommended for steady-state workloads.`,
          autoExecutable: false,
          tags: clusterTags,
        });
      }
    }
  } catch (error) {
    logger.warn('Error analyzing Fargate vs EC2', error);
  }

  return recommendations;
}

/**
 * Analyze cluster autoscaler configuration
 */
async function analyzeClusterAutoscaler(
  clusterName: string,
  nodegroups: Nodegroup[],
  nodegroupDetails: Array<{
    name: string;
    minSize: number;
    maxSize: number;
    desiredSize: number;
    nodeCount: number;
  }>,
  clusterTags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
  const recommendations: OptimizationRecommendation[] = [];

  // Analyze each nodegroup for autoscaler configuration
  for (const detail of nodegroupDetails) {
    const { name, minSize, maxSize, desiredSize, nodeCount } = detail;

    // Check for static sizing (min = max = desired)
    if (minSize === maxSize && maxSize === desiredSize && nodeCount > 0) {
      recommendations.push({
        resourceId: `${clusterName}/${name}`,
        resourceType: 'EKS',
        currentConfiguration: {
          nodegroupName: name,
          minSize,
          maxSize,
          desiredSize,
          scalingEnabled: false,
        },
        recommendedConfiguration: {
          minSize: Math.max(1, Math.floor(desiredSize * 0.5)),
          maxSize: Math.ceil(desiredSize * 1.5),
          scalingEnabled: true,
          recommendation: 'Enable Cluster Autoscaler',
        },
        estimatedMonthlySavings: 0, // Indirect savings through better utilization
        confidence: 'MEDIUM',
        actionType: 'MODIFY',
        reasoning: `Node group has static sizing (min=${minSize}, max=${maxSize}, desired=${desiredSize}), preventing automatic scaling. Enable Cluster Autoscaler and configure appropriate min/max boundaries to optimize costs during low-traffic periods. Recommended: min=${Math.max(1, Math.floor(desiredSize * 0.5))}, max=${Math.ceil(desiredSize * 1.5)} to allow 50% scale-down and 50% scale-up capacity.`,
        autoExecutable: false,
        tags: clusterTags,
      });
    }

    // Check if hitting max capacity frequently (desired = max)
    if (desiredSize === maxSize && maxSize > minSize && nodeCount > 0) {
      recommendations.push({
        resourceId: `${clusterName}/${name}`,
        resourceType: 'EKS',
        currentConfiguration: {
          nodegroupName: name,
          minSize,
          maxSize,
          desiredSize,
          atMaxCapacity: true,
        },
        recommendedConfiguration: {
          maxSize: Math.ceil(maxSize * 1.3),
          recommendation: 'Increase max capacity',
        },
        estimatedMonthlySavings: 0,
        confidence: 'MEDIUM',
        actionType: 'MODIFY',
        reasoning: `Node group is at maximum capacity (desired=${desiredSize}, max=${maxSize}), potentially causing pod scheduling failures. Increase max size to ${Math.ceil(maxSize * 1.3)} to provide headroom for traffic spikes. Also consider adding overprovisioning pods for faster scaling response.`,
        autoExecutable: false,
        tags: clusterTags,
      });
    }

    // Check for overly restrictive min size
    if (minSize > 0 && desiredSize > minSize && desiredSize < minSize * 1.3 && nodeCount > 0) {
      const recommendedMin = Math.max(1, Math.floor(minSize * 0.7));
      recommendations.push({
        resourceId: `${clusterName}/${name}`,
        resourceType: 'EKS',
        currentConfiguration: {
          nodegroupName: name,
          minSize,
          desiredSize,
          underutilizedCapacity: true,
        },
        recommendedConfiguration: {
          minSize: recommendedMin,
          recommendation: 'Lower minimum node count',
        },
        estimatedMonthlySavings: 0,
        confidence: 'LOW',
        actionType: 'MODIFY',
        reasoning: `Node group minimum (${minSize}) is close to desired size (${desiredSize}), limiting scale-down opportunities. Consider reducing minimum to ${recommendedMin} to allow Cluster Autoscaler to scale down during off-peak hours. Ensure this aligns with your high-availability requirements.`,
        autoExecutable: false,
        tags: clusterTags,
      });
    }
  }

  return recommendations;
}

/**
 * Analyze pod density optimization
 */
async function analyzePodDensity(
  clusterName: string,
  nodegroups: Nodegroup[],
  nodegroupDetails: Array<{
    name: string;
    instanceType: string;
    nodeCount: number;
    monthlyCost: number;
    priceSource: PriceSource;
  }>,
  podMetrics: Datapoint[],
  clusterTags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
  const recommendations: OptimizationRecommendation[] = [];
  const region = scanRegion();

  for (const detail of nodegroupDetails) {
    const { name, instanceType, nodeCount, monthlyCost, priceSource: currentSource } = detail;

    if (nodeCount === 0 || instanceType === 'unknown') continue;

    // Get max pod capacity for instance type
    const maxPodCapacity = INSTANCE_POD_CAPACITY[instanceType];

    if (!maxPodCapacity) {
continue;
    }

    // Estimate current pod count (use metrics if available, otherwise estimate)
    const avgPodsPerNode = podMetrics.length > 0 ? calculateAverage(podMetrics) : maxPodCapacity * 0.4; // 40% estimate
    const podDensityUtilization = (avgPodsPerNode / maxPodCapacity) * 100;

    // If pod density is low (< 40%), recommend smaller instance type
    if (podDensityUtilization < 40 && avgPodsPerNode < 20) {
      // Find alternative instance types with better pod density match
      const alternatives = await findAlternativeInstanceTypes(
        instanceType,
        avgPodsPerNode,
        maxPodCapacity,
        region
      );

      if (alternatives.length > 0) {
        const bestAlternative = alternatives[0]!;
        const potentialSavings = monthlyCost - bestAlternative.estimatedMonthlyCost;

        if (potentialSavings > 5) {
          recommendations.push({
            resourceId: `${clusterName}/${name}`,
            resourceType: 'EKS',
            currentConfiguration: {
              nodegroupName: name,
              instanceType,
              maxPodCapacity,
              avgPodsPerNode: avgPodsPerNode.toFixed(1),
              podDensityUtilization: podDensityUtilization.toFixed(1) + '%',
              monthlyCost,
            },
            recommendedConfiguration: {
              instanceType: bestAlternative.instanceType,
              maxPodCapacity: bestAlternative.maxPods,
              estimatedMonthlyCost: bestAlternative.estimatedMonthlyCost,
              podDensityUtilization: ((avgPodsPerNode / bestAlternative.maxPods) * 100).toFixed(1) + '%',
            },
            estimatedMonthlySavings: potentialSavings,
            priceSource: combinedSource({ price: monthlyCost, source: currentSource }, { price: 0, source: bestAlternative.priceSource }),
            confidence: avgPodsPerNode > 5 ? 'MEDIUM' : 'LOW',
            actionType: 'RESIZE',
            reasoning: `Low pod density (${podDensityUtilization.toFixed(1)}%): Running ${avgPodsPerNode.toFixed(1)} pods on nodes with ${maxPodCapacity} pod capacity. Instance type ${instanceType} is over-provisioned for the workload. Switching to ${bestAlternative.instanceType} (max ${bestAlternative.maxPods} pods) would improve pod density to ${((avgPodsPerNode / bestAlternative.maxPods) * 100).toFixed(1)}% and save $${potentialSavings.toFixed(2)}/month while maintaining adequate capacity.`,
            autoExecutable: false,
            tags: clusterTags,
          });
        }
      }
    }

    // If pod density is very high (> 85%), warn about potential capacity issues
    if (podDensityUtilization > 85) {
      recommendations.push({
        resourceId: `${clusterName}/${name}`,
        resourceType: 'EKS',
        currentConfiguration: {
          nodegroupName: name,
          instanceType,
          maxPodCapacity,
          avgPodsPerNode: avgPodsPerNode.toFixed(1),
          podDensityUtilization: podDensityUtilization.toFixed(1) + '%',
        },
        recommendedConfiguration: {
          recommendation: 'Increase instance size or add nodes',
          warning: 'High pod density may cause scheduling issues',
        },
        estimatedMonthlySavings: 0,
        confidence: 'MEDIUM',
        actionType: 'MODIFY',
        reasoning: `High pod density (${podDensityUtilization.toFixed(1)}%): Running ${avgPodsPerNode.toFixed(1)} pods approaching the ${maxPodCapacity} pod limit. This leaves little room for new pod scheduling and may cause deployment failures. Consider using larger instance types with higher pod capacity or scaling out the node group.`,
        autoExecutable: false,
        tags: clusterTags,
      });
    }
  }

  return recommendations;
}

/**
 * Find alternative instance types for better pod density
 */
async function findAlternativeInstanceTypes(
  currentInstanceType: string,
  avgPodsPerNode: number,
  currentMaxPods: number,
  region: string
): Promise<Array<{ instanceType: string; maxPods: number; estimatedMonthlyCost: number; priceSource: PriceSource }>> {
  const alternatives: Array<{ instanceType: string; maxPods: number; estimatedMonthlyCost: number; priceSource: PriceSource }> = [];

  try {
    const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
    const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

    // Look for instance types with pod capacity closer to current usage
    const targetPodCapacity = Math.ceil(avgPodsPerNode * 1.3); // 30% headroom

    for (const [instanceType, maxPods] of Object.entries(INSTANCE_POD_CAPACITY)) {
      // Skip if pod capacity is too low or same as current
      if (maxPods < targetPodCapacity || instanceType === currentInstanceType) continue;

      // Only consider instance types that are smaller or similarly sized
      if (maxPods > currentMaxPods * 0.8) continue;

      try {
        const quote = useDynamicPricing
          ? await pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region)
          : legacyPrice(50);
        const cost = quote.price;

        alternatives.push({
          instanceType,
          maxPods,
          estimatedMonthlyCost: cost,
          priceSource: quote.source,
        });
      } catch (error) {
    // Best effort: ignore this failure.
}
    }

    // Sort by cost (cheapest first)
    alternatives.sort((a, b) => a.estimatedMonthlyCost - b.estimatedMonthlyCost);

    return alternatives.slice(0, 3); // Return top 3 alternatives
  } catch (error) {
    logger.warn('Error finding alternative instance types', error);
    return [];
  }
}

async function analyzeNodegroup(
  clusterName: string,
  nodegroup: Nodegroup,
  avgCpu: number,
  avgMemory: number,
  clusterTags: Record<string, string>
): Promise<OptimizationRecommendation[]> {
  const recommendations: OptimizationRecommendation[] = [];

  if (!nodegroup.nodegroupName || !nodegroup.scalingConfig) return [];

  const desiredSize = nodegroup.scalingConfig.desiredSize || 0;
  const minSize = nodegroup.scalingConfig.minSize || 0;
  const maxSize = nodegroup.scalingConfig.maxSize || 0;
  const instanceType = nodegroup.instanceTypes?.[0] || 'unknown';
  const region = scanRegion();

  // Check for idle nodegroup
  if (desiredSize === 0) {
    recommendations.push({
      resourceId: `${clusterName}/${nodegroup.nodegroupName}`,
      resourceType: 'EKS',
      currentConfiguration: {
        nodegroupName: nodegroup.nodegroupName,
        desiredSize: 0,
        instanceType,
      },
      recommendedConfiguration: {},
      estimatedMonthlySavings: 0, // No cost if already at 0
      confidence: 'LOW',
      actionType: 'TERMINATE',
      reasoning: `Nodegroup has 0 desired nodes. Consider removing if not needed.`,
      autoExecutable: false,
      tags: clusterTags,
    });
    return recommendations;
  }

  // Enhanced rightsizing with multi-instance type analysis
  if (instanceType !== 'unknown' && desiredSize > 0) {
    try {
      // Get current instance pricing
      const dynamicPricingEnabled = await getConfig('ENABLE_DYNAMIC_PRICING');
      const useDynamicPricing = dynamicPricingEnabled?.toLowerCase() === 'true';

      const currentQuote = useDynamicPricing
        ? await pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region)
        : legacyPrice(50);
      const currentInstanceCost = currentQuote.price;

      const currentMonthlyCost = currentInstanceCost * desiredSize;

      // Determine workload profile based on CPU/Memory ratio
      const cpuMemoryRatio = avgMemory > 0 ? avgCpu / avgMemory : 1;
      let workloadType: 'compute-optimized' | 'general-purpose' | 'memory-optimized' = 'general-purpose';

      if (cpuMemoryRatio > 1.5) {
        workloadType = 'compute-optimized';
      } else if (cpuMemoryRatio < 0.7) {
        workloadType = 'memory-optimized';
      }

      // Get alternative instance types
      const alternatives = INSTANCE_ALTERNATIVES[workloadType] || [];
      const bestAlternatives: Array<{
        instanceType: string;
        monthlyCost: number;
        savings: number;
        architecture: string;
        family: string;
        priceSource: PriceSource;
      }> = [];

      for (const alt of alternatives) {
        try {
          const altQuote = useDynamicPricing
            ? await pricingService.quoteOnDemandPrice('AmazonEC2', alt.type, region)
            : legacyPrice(50);
          const altCost = altQuote.price;

          const altMonthlyCost = altCost * desiredSize;
          const savings = currentMonthlyCost - altMonthlyCost;

          if (savings > 10) {
            bestAlternatives.push({
              instanceType: alt.type,
              monthlyCost: altMonthlyCost,
              savings,
              architecture: alt.architecture,
              family: alt.family,
              priceSource: combinedSource(currentQuote, altQuote),
            });
          }
        } catch (error) {
    // Best effort: ignore this failure.
}
      }

      // Sort by savings (highest first)
      bestAlternatives.sort((a, b) => b.savings - a.savings);

      // Generate recommendation for best alternative
      if (bestAlternatives.length > 0) {
        const best = bestAlternatives[0]!;
        const isGraviton = best.architecture === 'arm64';

        recommendations.push({
          resourceId: `${clusterName}/${nodegroup.nodegroupName}`,
          resourceType: 'EKS',
          currentConfiguration: {
            nodegroupName: nodegroup.nodegroupName,
            instanceType,
            nodeCount: desiredSize,
            monthlyCost: currentMonthlyCost,
            avgCpuUtilization: avgCpu.toFixed(2) + '%',
            avgMemoryUtilization: avgMemory.toFixed(2) + '%',
            workloadType,
          },
          recommendedConfiguration: {
            instanceType: best.instanceType,
            architecture: best.architecture,
            family: best.family,
            estimatedMonthlyCost: best.monthlyCost,
            alternativeOptions: bestAlternatives.slice(0, 3).map(a => ({
              type: a.instanceType,
              savings: `$${a.savings.toFixed(2)}/month`,
              architecture: a.architecture,
            })),
          },
          estimatedMonthlySavings: best.savings,
          priceSource: best.priceSource,
          confidence: avgCpu > 10 && avgMemory > 10 ? 'HIGH' : 'MEDIUM',
          actionType: 'RESIZE',
          reasoning: `${workloadType === 'compute-optimized' ? 'CPU-intensive' : workloadType === 'memory-optimized' ? 'Memory-intensive' : 'Balanced'} workload detected (CPU: ${avgCpu.toFixed(1)}%, Memory: ${avgMemory.toFixed(1)}%). Current ${instanceType} nodes can be optimized. Recommended: ${best.instanceType} (${best.family} family, ${best.architecture} architecture)${isGraviton ? ' - Graviton-based instance offers better price-performance' : ''}. This would save $${best.savings.toFixed(2)}/month (${((best.savings / currentMonthlyCost) * 100).toFixed(1)}% reduction).${isGraviton ? ' Note: Verify application ARM64 compatibility before migration.' : ''}`,
          autoExecutable: false,
          tags: clusterTags,
        });
      }

      // Check for burstable instance opportunity
      if (avgCpu < 20 && !instanceType.startsWith('t3') && !instanceType.startsWith('t4g')) {
        const burstableOption = avgCpu < 15 ? 't4g.medium' : 't4g.large'; // Graviton-based t4g
        try {
          const burstableQuote = useDynamicPricing
            ? await pricingService.quoteOnDemandPrice('AmazonEC2', burstableOption, region)
            : legacyPrice(30);
          const burstableCost = burstableQuote.price;

          const burstableMonthlyCost = burstableCost * desiredSize;
          const burstableSavings = currentMonthlyCost - burstableMonthlyCost;

          if (burstableSavings > 20) {
            recommendations.push({
              resourceId: `${clusterName}/${nodegroup.nodegroupName}`,
              resourceType: 'EKS',
              currentConfiguration: {
                nodegroupName: nodegroup.nodegroupName,
                instanceType,
                avgCpuUtilization: avgCpu.toFixed(2) + '%',
                currentMonthlyCost,
              },
              recommendedConfiguration: {
                instanceType: burstableOption,
                instanceFamily: 'Burstable (t4g - Graviton2)',
                estimatedMonthlyCost: burstableMonthlyCost,
              },
              estimatedMonthlySavings: burstableSavings,
              priceSource: combinedSource(currentQuote, burstableQuote),
              confidence: avgCpu < 15 ? 'HIGH' : 'MEDIUM',
              actionType: 'RESIZE',
              reasoning: `Low average CPU utilization (${avgCpu.toFixed(1)}%) indicates burstable instances may be suitable. ${burstableOption} (Graviton2-based) provides baseline performance with burst capability at significantly lower cost. Would save $${burstableSavings.toFixed(2)}/month. Best for workloads with sporadic CPU spikes. Monitor CPU credits to ensure burst capacity is sufficient.`,
              autoExecutable: false,
              tags: clusterTags,
            });
          }
        } catch (error) {
    // Best effort: ignore this failure.
}
      }
    } catch (error) {
      logger.warn(`Error analyzing nodegroup ${nodegroup.nodegroupName}`, error);
    }
  }

  return recommendations;
}

/**
 * Generate cluster consolidation recommendations
 */
async function generateClusterConsolidationRecommendations(
  clusterAnalysisData: ClusterAnalysisData[]
): Promise<OptimizationRecommendation[]> {
  const recommendations: OptimizationRecommendation[] = [];

  // Identify consolidation candidates
  const consolidationCandidates: ClusterAnalysisData[] = [];

  for (const data of clusterAnalysisData) {
    // Criteria for consolidation candidate:
    // 1. Low utilization (< 30%)
    // 2. Small node count (< 5 nodes)
    // 3. Has actual nodes running
    if (
      data.avgCpu < 30 &&
      data.avgMemory < 30 &&
      data.totalNodes > 0 &&
      data.totalNodes < 5
    ) {
      consolidationCandidates.push(data);
    }
  }

  // Need at least 2 candidates to consolidate
  if (consolidationCandidates.length < 2) {
    return recommendations;
  }

  // Group candidates by region (from cluster ARN) and similar tags
  const candidatesByRegion: Map<string, ClusterAnalysisData[]> = new Map();

  for (const candidate of consolidationCandidates) {
    const region = scanRegion();
    if (!candidatesByRegion.has(region)) {
      candidatesByRegion.set(region, []);
    }
    candidatesByRegion.get(region)!.push(candidate);
  }

  // Generate consolidation recommendations for each region
  for (const [region, candidates] of Array.from(candidatesByRegion.entries())) {
    if (candidates.length < 2) continue;

    const totalNodes = candidates.reduce((sum, c) => sum + c.totalNodes, 0);
    const totalCost = candidates.reduce((sum, c) => sum + c.totalMonthlyCost, 0);
    const avgUtilization = candidates.reduce((sum, c) => sum + c.avgCpu, 0) / candidates.length;

    // Calculate consolidated cluster cost
    // Savings: eliminate N-1 cluster base costs, plus some node consolidation efficiency
    const numClusters = candidates.length;
    const consolidatedClusterBaseCost = EKS_CLUSTER_MONTHLY; // One cluster instead of N
    const eliminatedClusterCosts = (numClusters - 1) * EKS_CLUSTER_MONTHLY;

    // Assume 20% node reduction through better bin-packing
    const consolidatedNodeCount = Math.ceil(totalNodes * 0.8);
    const avgNodeCost = totalNodes > 0 ? (totalCost - numClusters * EKS_CLUSTER_MONTHLY) / totalNodes : 0;
    const consolidatedNodeCost = consolidatedNodeCount * avgNodeCost;

    const consolidatedTotalCost = consolidatedClusterBaseCost + consolidatedNodeCost;
    const totalSavings = totalCost - consolidatedTotalCost;

    if (totalSavings > 50) {
      const clusterNames = candidates.map(c => c.cluster.name).join(', ');

      recommendations.push({
        resourceId: `consolidation/${region}/${numClusters}-clusters`,
        resourceType: 'EKS',
        currentConfiguration: {
          clusters: numClusters,
          clusterNames,
          totalNodes,
          totalMonthlyCost: totalCost,
          avgCpuUtilization: avgUtilization.toFixed(2) + '%',
          clusterDetails: candidates.map(c => ({
            name: c.cluster.name,
            nodes: c.totalNodes,
            cost: c.totalMonthlyCost,
            utilization: `${c.avgCpu.toFixed(1)}%`,
          })),
        },
        recommendedConfiguration: {
          consolidatedClusters: 1,
          estimatedNodes: consolidatedNodeCount,
          estimatedMonthlyCost: consolidatedTotalCost,
          strategy: 'Namespace-based isolation',
          implementation: [
            'Create single consolidated cluster',
            'Use Kubernetes namespaces for workload isolation',
            'Implement namespace-based RBAC policies',
            'Configure resource quotas per team/application',
            'Use network policies for namespace isolation',
            'Migrate workloads incrementally',
          ],
        },
        estimatedMonthlySavings: totalSavings,
        priceSource: 'legacy-table', // includes the embedded EKS_CLUSTER_MONTHLY fee
        confidence: 'MEDIUM',
        actionType: 'MODIFY',
        reasoning: `${numClusters} underutilized clusters detected in ${region} (${clusterNames}). Combined: ${totalNodes} nodes, ${avgUtilization.toFixed(1)}% average utilization, $${totalCost.toFixed(2)}/month total cost. Consolidating into a single cluster would: 1) Eliminate ${numClusters - 1} × $${EKS_CLUSTER_MONTHLY}/month cluster base costs = $${eliminatedClusterCosts.toFixed(2)}/month, 2) Improve bin-packing efficiency (~20% node reduction), 3) Simplify operations and reduce management overhead. Estimated consolidated cost: $${consolidatedTotalCost.toFixed(2)}/month. Total savings: $${totalSavings.toFixed(2)}/month (${((totalSavings / totalCost) * 100).toFixed(1)}%). Use Kubernetes namespaces for workload isolation with RBAC and resource quotas.`,
        autoExecutable: false,
        tags: {
          consolidation: 'true',
          region,
          clusterCount: numClusters.toString(),
        },
      });
    }
  }

  return recommendations;
}

async function getEKSMetrics(
  clusterName: string,
  metricName: string,
  startTime: Date,
  endTime: Date,
  dimensions?: Array<{ Name: string; Value: string }>
): Promise<Datapoint[]> {
  const defaultDimensions = dimensions || [
    {
      Name: 'ClusterName',
      Value: clusterName,
    },
  ];

  const command = new GetMetricStatisticsCommand({
    Namespace: 'ContainerInsights',
    MetricName: metricName,
    Dimensions: defaultDimensions,
    StartTime: startTime,
    EndTime: endTime,
    Period: 3600, // 1 hour
    Statistics: ['Average'],
  });

  try {
    const response = await cloudwatchClient.send(command);
    return response.Datapoints || [];
  } catch (error) {
    logger.warn(`Error getting EKS metrics for ${clusterName}, metric ${metricName}`, error);
    return [];
  }
}

function calculateAverage(datapoints: Datapoint[]): number {
  if (datapoints.length === 0) return 0;
  const sum = datapoints.reduce((acc, dp) => acc + (dp.Average || 0), 0);
  return sum / datapoints.length;
}

/**
 * Calculate spot instance savings for EKS nodes
 */
async function calculateSpotInstanceSavings(
  instanceType: string,
  region: string,
  nodeCount: number
): Promise<{
  savingsPercentage: number;
  monthlySavings: number;
  interruptionRate: number;
  avgSpotPrice: number;
  priceSource: PriceSource;
}> {
  try {
    // Get spot price history for the last 30 days
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000); // 7 days

    const command = new DescribeSpotPriceHistoryCommand({
      InstanceTypes: [instanceType as any], // AWS SDK type is overly strict
      ProductDescriptions: ['Linux/UNIX'],
      StartTime: startTime,
      EndTime: endTime,
      MaxResults: 1000,
    });

    const response = await ec2Client.send(command);
    const spotPrices = response.SpotPriceHistory || [];

    if (spotPrices.length === 0) {
      // No spot price data, estimate 70% savings
      const onDemandPrice = await pricingService.getOnDemandPrice('AmazonEC2', instanceType, region);
      const estimatedSpotPrice = onDemandPrice * 0.3; // 70% savings estimate
      const monthlySavings = (onDemandPrice - estimatedSpotPrice) * nodeCount;

      return {
        savingsPercentage: 70,
        monthlySavings,
        interruptionRate: 5, // Conservative estimate
        avgSpotPrice: estimatedSpotPrice,
        priceSource: 'legacy-table', // spot price estimated as 30% of on-demand
      };
    }

    // Calculate average spot price
    const prices = spotPrices.map(sp => parseFloat(sp.SpotPrice || '0'));
    const avgSpotPrice = prices.reduce((sum, p) => sum + p, 0) / prices.length;
    const avgSpotMonthly = avgSpotPrice * 730;

    // Get on-demand price
    const onDemandQuote = await pricingService.quoteOnDemandPrice('AmazonEC2', instanceType, region);
    const onDemandMonthly = onDemandQuote.price;

    const savingsPercentage = ((onDemandMonthly - avgSpotMonthly) / onDemandMonthly) * 100;
    const monthlySavings = (onDemandMonthly - avgSpotMonthly) * nodeCount;

    // Estimate interruption rate (simplified - based on price volatility)
    const priceStdDev = Math.sqrt(
      prices.reduce((sum, p) => sum + Math.pow(p - avgSpotPrice, 2), 0) / prices.length
    );
    const cv = avgSpotPrice > 0 ? priceStdDev / avgSpotPrice : 0;
    const interruptionRate = Math.min(20, cv * 100); // Higher volatility = higher interruption risk

    return {
      savingsPercentage,
      monthlySavings,
      interruptionRate,
      avgSpotPrice: avgSpotMonthly,
      priceSource: onDemandQuote.source,
    };
  } catch (error) {
    logger.warn(`Error calculating spot savings for ${instanceType}`, error);
    // Return conservative estimate
    const onDemandPrice = await pricingService.getOnDemandPrice('AmazonEC2', instanceType, region);
    return {
      savingsPercentage: 50,
      monthlySavings: onDemandPrice * 0.5 * nodeCount,
      interruptionRate: 10,
      avgSpotPrice: onDemandPrice * 0.5,
      priceSource: 'legacy-table', // spot price estimated as 50% of on-demand
    };
  }
}

