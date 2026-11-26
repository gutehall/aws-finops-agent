/**
 * Comprehensive ECS Workload Analyzer
 * Provides deep analysis of ECS clusters, services, tasks, and container configurations
 * with Container Insights integration, cost optimization, and auto-scaling recommendations
 */

import {
  ECSClient,
  ListClustersCommand,
  DescribeClustersCommand,
  ListServicesCommand,
  DescribeServicesCommand,
  ListTasksCommand,
  DescribeTasksCommand,
  DescribeTaskDefinitionCommand,
  DescribeContainerInstancesCommand,
  type Cluster,
  type Service,
  type Task,
  type TaskDefinition,
  type ContainerInstance,
} from '@aws-sdk/client-ecs';
import {
  CloudWatchClient,
  GetMetricStatisticsCommand,
  type Datapoint,
} from '@aws-sdk/client-cloudwatch';
import {
  ApplicationAutoScalingClient,
  DescribeScalableTargetsCommand,
  DescribeScalingPoliciesCommand,
} from '@aws-sdk/client-application-auto-scaling';
import { EC2Client, DescribeInstancesCommand } from '@aws-sdk/client-ec2';
import { type RightSizingRecommendation, type WasteDetectionResult } from '../types/dynamic-analysis.js';
import { logger } from '../utils/logger.js';
import { AWSPricingService, combinedSource, legacyPrice, type PriceQuote, type PriceSource } from '../services/aws-pricing-service.js';
import { regionalClient, scanRegion } from '../aws/scan-scope.js';
import { recordIdentity } from '../identity.js';

const ecsClient = regionalClient(ECSClient);
const cloudwatchClient = regionalClient(CloudWatchClient);
const autoScalingClient = regionalClient(ApplicationAutoScalingClient);
const ec2Client = regionalClient(EC2Client);
const pricingService = new AWSPricingService();

export interface ECSAnalysisResult {
  clusters: ClusterAnalysis[];
  services: ServiceAnalysis[];
  tasks: TaskAnalysis[];
  recommendations: RightSizingRecommendation[];
  wasteDetected: WasteDetectionResult[];
  totalMonthlyCost: number;
  potentialSavings: number;
  summary: {
    totalClusters: number;
    totalServices: number;
    totalTasks: number;
    fargateTaskCount: number;
    ec2TaskCount: number;
    averageCPUUtilization: number;
    averageMemoryUtilization: number;
    underutilizedServices: number;
    idleClusters: number;
  };
}

export interface ClusterAnalysis {
  clusterName: string;
  clusterArn: string;
  status: string;
  capacityProviders: string[];
  runningTasksCount: number;
  pendingTasksCount: number;
  activeServicesCount: number;
  registeredContainerInstancesCount: number;
  metrics: {
    avgCPUUtilization: number;
    maxCPUUtilization: number;
    avgMemoryUtilization: number;
    maxMemoryUtilization: number;
    avgCPUReservation: number;
    avgMemoryReservation: number;
  };
  monthlyCost: number;
  recommendations: string[];
}

export interface ServiceAnalysis {
  serviceName: string;
  serviceArn: string;
  clusterName: string;
  status: string;
  launchType: string;
  desiredCount: number;
  runningCount: number;
  pendingCount: number;
  taskDefinition: string;
  loadBalancers: any[];
  metrics: {
    avgCPUUtilization: number;
    maxCPUUtilization: number;
    avgMemoryUtilization: number;
    maxMemoryUtilization: number;
  };
  autoScaling: {
    enabled: boolean;
    minCapacity?: number;
    maxCapacity?: number;
    targetCPU?: number;
    targetMemory?: number;
  };
  monthlyCost: number;
  priceSource: PriceSource;
  recommendations: string[];
}

export interface TaskAnalysis {
  taskArn: string;
  taskDefinitionArn: string;
  clusterName: string;
  launchType: string;
  cpu: string;
  memory: string;
  containers: ContainerAnalysis[];
  metrics: {
    avgCPUUtilization: number;
    avgMemoryUtilization: number;
  };
  monthlyCost: number;
  priceSource: PriceSource;
  recommendations: string[];
}

export interface ContainerAnalysis {
  name: string;
  image: string;
  cpu?: number;
  memory?: number;
  memoryReservation?: number;
  essential: boolean;
}

export class ECSComprehensiveAnalyzer {
  constructor(
    private readonly pricingService: AWSPricingService = new AWSPricingService()
  ) { }

  async analyze(): Promise<ECSAnalysisResult> {
    logger.info('🐋 Starting comprehensive ECS workload analysis...');
    const startTime = Date.now();

    try {
      const clusters = await this.getAllClusters();
      logger.info(`Found ${clusters.length} ECS clusters`);

      const clusterAnalyses: ClusterAnalysis[] = [];
      const serviceAnalyses: ServiceAnalysis[] = [];
      const taskAnalyses: TaskAnalysis[] = [];
      const recommendations: RightSizingRecommendation[] = [];
      const wasteDetected: WasteDetectionResult[] = [];

      let totalCost = 0;
      let potentialSavings = 0;
      let totalCPU = 0;
      let totalMemory = 0;
      let metricCount = 0;
      let underutilizedServices = 0;
      let idleClusters = 0;
      let fargateTaskCount = 0;
      let ec2TaskCount = 0;

      for (const cluster of clusters) {
        if (!cluster.clusterName || !cluster.clusterArn) continue;

        // Analyze cluster
        const clusterAnalysis = await this.analyzeCluster(cluster);
        clusterAnalyses.push(clusterAnalysis);
        totalCost += clusterAnalysis.monthlyCost;

        if (clusterAnalysis.metrics.avgCPUUtilization === 0 &&
          clusterAnalysis.runningTasksCount === 0) {
          idleClusters++;
        }

        // Analyze services in cluster
        const services = await this.getClusterServices(cluster.clusterArn);
        for (const service of services) {
          const serviceAnalysis = await this.analyzeService(service, cluster.clusterName);
          serviceAnalyses.push(serviceAnalysis);
          totalCost += serviceAnalysis.monthlyCost;

          totalCPU += serviceAnalysis.metrics.avgCPUUtilization;
          totalMemory += serviceAnalysis.metrics.avgMemoryUtilization;
          metricCount++;

          if (serviceAnalysis.metrics.avgCPUUtilization < 30 &&
            serviceAnalysis.metrics.avgMemoryUtilization < 30) {
            underutilizedServices++;
          }

          // Generate recommendations
          const serviceRecs = await this.generateServiceRecommendations(serviceAnalysis);
          recommendations.push(...serviceRecs);
          potentialSavings += serviceRecs.reduce((sum, rec) => sum + rec.estimatedMonthlySavings, 0);

          // Detect waste
          const serviceWaste = this.detectServiceWaste(serviceAnalysis);
          if (serviceWaste) {
            wasteDetected.push(serviceWaste);
          }
        }

        // Analyze running tasks (sample)
        const tasks = await this.getClusterTasks(cluster.clusterArn, 10);
        for (const task of tasks) {
          if (task.launchType === 'FARGATE') fargateTaskCount++;
          if (task.launchType === 'EC2') ec2TaskCount++;

          const taskAnalysis = await this.analyzeTask(task, cluster.clusterName);
          taskAnalyses.push(taskAnalysis);

          // Task-level recommendations
          const taskRecs = await this.generateTaskRecommendations(taskAnalysis);
          recommendations.push(...taskRecs);
          potentialSavings += taskRecs.reduce((sum, rec) => sum + rec.estimatedMonthlySavings, 0);
        }
      }

      const duration = Date.now() - startTime;
      logger.info(`✅ ECS analysis completed in ${duration}ms`);

      return {
        clusters: clusterAnalyses,
        services: serviceAnalyses,
        tasks: taskAnalyses,
        recommendations,
        wasteDetected,
        totalMonthlyCost: totalCost,
        potentialSavings,
        summary: {
          totalClusters: clusters.length,
          totalServices: serviceAnalyses.length,
          totalTasks: taskAnalyses.length,
          fargateTaskCount,
          ec2TaskCount,
          averageCPUUtilization: metricCount > 0 ? totalCPU / metricCount : 0,
          averageMemoryUtilization: metricCount > 0 ? totalMemory / metricCount : 0,
          underutilizedServices,
          idleClusters,
        },
      };
    } catch (error) {
      logger.error('ECS analysis failed', error);
      throw error;
    }
  }

  private async getAllClusters(): Promise<Cluster[]> {
    try {
      const listCommand = new ListClustersCommand({ maxResults: 100 });
      const listResponse = await ecsClient.send(listCommand);

      if (!listResponse.clusterArns || listResponse.clusterArns.length === 0) {
        return [];
      }

      const describeCommand = new DescribeClustersCommand({
        clusters: listResponse.clusterArns,
        include: ['STATISTICS', 'TAGS'],
      });

      const describeResponse = await ecsClient.send(describeCommand);
      const clusters = describeResponse.clusters || [];

      return clusters.filter(
        (cluster) => cluster.clusterName
      );
    } catch (error) {
      logger.error('Failed to get ECS clusters', error);
      return [];
    }
  }

  private async analyzeCluster(cluster: Cluster): Promise<ClusterAnalysis> {
    const clusterName = cluster.clusterName!;
    const clusterArn = cluster.clusterArn!;

    // Get metrics for last 7 days
    const metrics = await this.getClusterMetrics(clusterName);

    // Calculate cluster cost (for EC2-based clusters, estimate based on instances)
    let monthlyCost = 0;
    if (cluster.registeredContainerInstancesCount && cluster.registeredContainerInstancesCount > 0) {
      const containerInstances = await this.getContainerInstances(clusterArn);
      for (const instance of containerInstances) {
        monthlyCost += await this.estimateEC2InstanceCost(instance);
      }
    }

    // Generate recommendations
    const recommendations: string[] = [];
    if (metrics.avgCPUUtilization < 20 && metrics.avgMemoryUtilization < 20) {
      recommendations.push('Cluster is significantly underutilized - consider consolidating workloads');
    }
    if (cluster.runningTasksCount === 0 && cluster.activeServicesCount === 0) {
      recommendations.push('Cluster has no active workloads - consider deletion');
    }
    if (!cluster.capacityProviders?.includes('FARGATE') && cluster.runningTasksCount! < 10) {
      recommendations.push('Small workload - consider migrating to Fargate to reduce operational overhead');
    }
    if (metrics.avgCPUReservation > 80 || metrics.avgMemoryReservation > 80) {
      recommendations.push('Cluster capacity highly reserved - consider adding more instances or enabling auto-scaling');
    }

    return {
      clusterName,
      clusterArn,
      status: cluster.status || 'UNKNOWN',
      capacityProviders: cluster.capacityProviders || [],
      runningTasksCount: cluster.runningTasksCount || 0,
      pendingTasksCount: cluster.pendingTasksCount || 0,
      activeServicesCount: cluster.activeServicesCount || 0,
      registeredContainerInstancesCount: cluster.registeredContainerInstancesCount || 0,
      metrics,
      monthlyCost,
      recommendations,
    };
  }

  private async getClusterServices(clusterArn: string): Promise<Service[]> {
    try {
      const listCommand = new ListServicesCommand({
        cluster: clusterArn,
        maxResults: 100,
      });

      const listResponse = await ecsClient.send(listCommand);

      if (!listResponse.serviceArns || listResponse.serviceArns.length === 0) {
        return [];
      }

      const describeCommand = new DescribeServicesCommand({
        cluster: clusterArn,
        services: listResponse.serviceArns,
        include: ['TAGS'],
      });

      const describeResponse = await ecsClient.send(describeCommand);
      // Described with include: ['TAGS'], so no tags means none.
      for (const service of describeResponse.services ?? []) recordIdentity({ id: service.serviceName, tags: service.tags ?? [] });
      return describeResponse.services || [];
    } catch (error) {
      logger.error(`Failed to get services for cluster ${clusterArn}`, error);
      return [];
    }
  }

  private async analyzeService(service: Service, clusterName: string): Promise<ServiceAnalysis> {
    const serviceName = service.serviceName!;
    const serviceArn = service.serviceArn!;
    const launchType = service.launchType || 'EC2';

    // Get service metrics
    const metrics = await this.getServiceMetrics(clusterName, serviceName);

    // Get auto-scaling configuration
    const autoScaling = await this.getServiceAutoScaling(serviceArn);

    // Calculate service cost
    const { price: monthlyCost, source: priceSource } = await this.estimateServiceCost(service, metrics);

    // Generate recommendations
    const recommendations: string[] = [];
    if (service.desiredCount === 0 && service.runningCount === 0) {
      recommendations.push('Service has 0 desired count - consider deletion if no longer needed');
    }
    if (metrics.avgCPUUtilization < 20 && metrics.avgMemoryUtilization < 20 && service.runningCount! > 1) {
      recommendations.push(`Service is underutilized - consider reducing task count from ${service.runningCount} to ${Math.ceil(service.runningCount! / 2)}`);
    }
    if (!autoScaling.enabled && service.runningCount! > 3) {
      recommendations.push('Service has multiple tasks without auto-scaling - consider enabling auto-scaling for cost optimization');
    }
    if (metrics.avgCPUUtilization > 80 || metrics.avgMemoryUtilization > 80) {
      recommendations.push('Service is highly utilized - consider increasing task count or enabling auto-scaling');
    }
    if (launchType === 'EC2' && service.runningCount! < 5) {
      recommendations.push('Small service on EC2 - consider migrating to Fargate for simplified operations');
    }

    return {
      serviceName,
      serviceArn,
      clusterName,
      status: service.status || 'UNKNOWN',
      launchType,
      desiredCount: service.desiredCount || 0,
      runningCount: service.runningCount || 0,
      pendingCount: service.pendingCount || 0,
      taskDefinition: service.taskDefinition || '',
      loadBalancers: service.loadBalancers || [],
      metrics,
      autoScaling,
      monthlyCost,
      priceSource,
      recommendations,
    };
  }

  private async getClusterTasks(clusterArn: string, maxTasks: number = 10): Promise<Task[]> {
    try {
      const listCommand = new ListTasksCommand({
        cluster: clusterArn,
        maxResults: maxTasks,
      });

      const listResponse = await ecsClient.send(listCommand);

      if (!listResponse.taskArns || listResponse.taskArns.length === 0) {
        return [];
      }

      const describeCommand = new DescribeTasksCommand({
        cluster: clusterArn,
        tasks: listResponse.taskArns,
        include: ['TAGS'],
      });

      const describeResponse = await ecsClient.send(describeCommand);
      for (const task of describeResponse.tasks ?? []) recordIdentity({ id: task.taskArn, tags: task.tags ?? [] });
      return describeResponse.tasks || [];
    } catch (error) {
      logger.error(`Failed to get tasks for cluster ${clusterArn}`, error);
      return [];
    }
  }

  private async analyzeTask(task: Task, clusterName: string): Promise<TaskAnalysis> {
    const taskArn = task.taskArn!;
    const taskDefinitionArn = task.taskDefinitionArn!;
    const launchType = task.launchType || 'EC2';

    // Get task definition details
    const taskDefinition = await this.getTaskDefinition(taskDefinitionArn);

    const cpu = taskDefinition?.cpu || task.cpu || '0';
    const memory = taskDefinition?.memory || task.memory || '0';

    // Analyze containers
    const containers: ContainerAnalysis[] = (taskDefinition?.containerDefinitions || []).map((c) => ({
      name: c.name || 'unknown',
      image: c.image || 'unknown',
      cpu: c.cpu,
      memory: c.memory,
      memoryReservation: c.memoryReservation,
      essential: c.essential || false,
    }));

    // Get task metrics (if available)
    const metrics = {
      avgCPUUtilization: 0,
      avgMemoryUtilization: 0,
    };

    // Calculate task cost
    const { price: monthlyCost, source: priceSource } = await this.estimateTaskCost(launchType, cpu, memory);

    // Generate recommendations
    const recommendations: string[] = [];
    if (parseInt(cpu) > 2048 && metrics.avgCPUUtilization < 30) {
      recommendations.push('Task has high CPU allocation but low utilization - consider reducing CPU units');
    }
    if (parseInt(memory) > 4096 && metrics.avgMemoryUtilization < 30) {
      recommendations.push('Task has high memory allocation but low utilization - consider reducing memory');
    }
    if (containers.some((c) => !c.essential && c.cpu && c.cpu > 1024)) {
      recommendations.push('Non-essential containers consuming significant CPU - review necessity');
    }

    return {
      taskArn,
      taskDefinitionArn,
      clusterName,
      launchType,
      cpu,
      memory,
      containers,
      metrics,
      monthlyCost,
      priceSource,
      recommendations,
    };
  }

  private async getClusterMetrics(clusterName: string): Promise<{
    avgCPUUtilization: number;
    maxCPUUtilization: number;
    avgMemoryUtilization: number;
    maxMemoryUtilization: number;
    avgCPUReservation: number;
    avgMemoryReservation: number;
  }> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000);

    try {
      const [cpuUtil, memUtil, cpuRes, memRes] = await Promise.all([
        this.getMetricStatistics(clusterName, 'CPUUtilization', startTime, endTime),
        this.getMetricStatistics(clusterName, 'MemoryUtilization', startTime, endTime),
        this.getMetricStatistics(clusterName, 'CPUReservation', startTime, endTime),
        this.getMetricStatistics(clusterName, 'MemoryReservation', startTime, endTime),
      ]);

      return {
        avgCPUUtilization: this.calculateAverage(cpuUtil),
        maxCPUUtilization: Math.max(...cpuUtil.map((d) => d.Maximum || 0)),
        avgMemoryUtilization: this.calculateAverage(memUtil),
        maxMemoryUtilization: Math.max(...memUtil.map((d) => d.Maximum || 0)),
        avgCPUReservation: this.calculateAverage(cpuRes),
        avgMemoryReservation: this.calculateAverage(memRes),
      };
    } catch (error) {
      logger.warn(`Failed to get metrics for cluster ${clusterName}`, error);
      return {
        avgCPUUtilization: 0,
        maxCPUUtilization: 0,
        avgMemoryUtilization: 0,
        maxMemoryUtilization: 0,
        avgCPUReservation: 0,
        avgMemoryReservation: 0,
      };
    }
  }

  private async getServiceMetrics(clusterName: string, serviceName: string): Promise<{
    avgCPUUtilization: number;
    maxCPUUtilization: number;
    avgMemoryUtilization: number;
    maxMemoryUtilization: number;
  }> {
    const endTime = new Date();
    const startTime = new Date(endTime.getTime() - 7 * 24 * 60 * 60 * 1000);

    try {
      const [cpuUtil, memUtil] = await Promise.all([
        this.getMetricStatistics(clusterName, 'CPUUtilization', startTime, endTime, serviceName),
        this.getMetricStatistics(clusterName, 'MemoryUtilization', startTime, endTime, serviceName),
      ]);

      return {
        avgCPUUtilization: this.calculateAverage(cpuUtil),
        maxCPUUtilization: Math.max(...cpuUtil.map((d) => d.Maximum || 0)),
        avgMemoryUtilization: this.calculateAverage(memUtil),
        maxMemoryUtilization: Math.max(...memUtil.map((d) => d.Maximum || 0)),
      };
    } catch (error) {
      logger.warn(`Failed to get metrics for service ${serviceName}`, error);
      return {
        avgCPUUtilization: 0,
        maxCPUUtilization: 0,
        avgMemoryUtilization: 0,
        maxMemoryUtilization: 0,
      };
    }
  }

  private async getMetricStatistics(
    clusterName: string,
    metricName: string,
    startTime: Date,
    endTime: Date,
    serviceName?: string
  ): Promise<Datapoint[]> {
    const dimensions: any[] = [
      {
        Name: 'ClusterName',
        Value: clusterName,
      },
    ];

    if (serviceName) {
      dimensions.push({
        Name: 'ServiceName',
        Value: serviceName,
      });
    }

    const command = new GetMetricStatisticsCommand({
      Namespace: 'AWS/ECS',
      MetricName: metricName,
      Dimensions: dimensions,
      StartTime: startTime,
      EndTime: endTime,
      Period: 3600, // 1 hour
      Statistics: ['Average', 'Maximum'],
    });

    try {
      const response = await cloudwatchClient.send(command);
      return response.Datapoints || [];
    } catch (error) {
      logger.warn(`No metrics available for ${metricName}`, error);
      return [];
    }
  }

  private calculateAverage(datapoints: Datapoint[]): number {
    if (datapoints.length === 0) return 0;
    const sum = datapoints.reduce((acc, point) => acc + (point.Average || 0), 0);
    return sum / datapoints.length;
  }

  private async getServiceAutoScaling(serviceArn: string): Promise<{
    enabled: boolean;
    minCapacity?: number;
    maxCapacity?: number;
    targetCPU?: number;
    targetMemory?: number;
  }> {
    try {
      const resourceId = this.extractResourceIdFromArn(serviceArn);
      const command = new DescribeScalableTargetsCommand({
        ServiceNamespace: 'ecs',
        ResourceIds: [resourceId],
      });

      const response = await autoScalingClient.send(command);
      const target = response.ScalableTargets?.[0];

      if (!target) {
        return { enabled: false };
      }

      // Get scaling policies
      const policiesCommand = new DescribeScalingPoliciesCommand({
        ServiceNamespace: 'ecs',
        ResourceId: resourceId,
      });

      const policiesResponse = await autoScalingClient.send(policiesCommand);
      const cpuPolicy = policiesResponse.ScalingPolicies?.find((p: any) =>
        p.TargetTrackingScalingPolicyConfiguration?.PredefinedMetricSpecification?.PredefinedMetricType ===
        'ECSServiceAverageCPUUtilization'
      );
      const memoryPolicy = policiesResponse.ScalingPolicies?.find((p: any) =>
        p.TargetTrackingScalingPolicyConfiguration?.PredefinedMetricSpecification?.PredefinedMetricType ===
        'ECSServiceAverageMemoryUtilization'
      );

      return {
        enabled: true,
        minCapacity: target.MinCapacity,
        maxCapacity: target.MaxCapacity,
        targetCPU: cpuPolicy?.TargetTrackingScalingPolicyConfiguration?.TargetValue,
        targetMemory: memoryPolicy?.TargetTrackingScalingPolicyConfiguration?.TargetValue,
      };
    } catch (error) {
return { enabled: false };
    }
  }

  private extractResourceIdFromArn(serviceArn: string): string {
    // Convert service ARN to auto-scaling resource ID
    // arn:aws:ecs:region:account-id:service/cluster-name/service-name
    // -> service/cluster-name/service-name
    const parts = serviceArn.split(':');
    return parts[parts.length - 1]!;
  }

  private async getContainerInstances(clusterArn: string): Promise<ContainerInstance[]> {
    try {
      const listCommand = new ListTasksCommand({
        cluster: clusterArn,
        launchType: 'EC2',
        maxResults: 100,
      });

      const listResponse = await ecsClient.send(listCommand);

      if (!listResponse.taskArns || listResponse.taskArns.length === 0) {
        return [];
      }

      const describeCommand = new DescribeContainerInstancesCommand({
        cluster: clusterArn,
        containerInstances: listResponse.taskArns.slice(0, 10), // Sample
      });

      const describeResponse = await ecsClient.send(describeCommand);
      return describeResponse.containerInstances || [];
    } catch (error) {
      logger.warn(`Failed to get container instances for cluster ${clusterArn}`, error);
      return [];
    }
  }

  private async getTaskDefinition(taskDefinitionArn: string): Promise<TaskDefinition | null> {
    try {
      const command = new DescribeTaskDefinitionCommand({
        taskDefinition: taskDefinitionArn,
      });

      const response = await ecsClient.send(command);
      return response.taskDefinition || null;
    } catch (error) {
      logger.warn(`Failed to get task definition ${taskDefinitionArn}`, error);
      return null;
    }
  }

  private async estimateEC2InstanceCost(instance: ContainerInstance): Promise<number> {
    // Estimate EC2 instance cost based on instance type
    // This is a simplified calculation
    return 50; // Default $50/month per instance
  }

  private async estimateServiceCost(service: Service, metrics: any): Promise<PriceQuote> {
    const launchType = service.launchType || 'EC2';
    const taskCount = service.runningCount || 0;

    if (launchType === 'FARGATE') {
      // Get task definition to calculate Fargate cost
      if (service.taskDefinition) {
        const taskDef = await this.getTaskDefinition(service.taskDefinition);
        if (taskDef) {
          const cpu = parseInt(taskDef.cpu || '256');
          const memoryMB = parseInt(taskDef.memory || '512');
          const taskQuote = await this.estimateTaskCost('FARGATE', cpu.toString(), memoryMB.toString());
          return { price: taskQuote.price * taskCount, source: taskQuote.source };
        }
      }
      return legacyPrice(taskCount * 30); // Fallback estimate
    } else {
      // EC2 launch type - cost is attributed to cluster
      return legacyPrice(0);
    }
  }

  private async estimateTaskCost(launchType: string, cpu: string, memory: string): Promise<PriceQuote> {
    if (launchType !== 'FARGATE') {
      return legacyPrice(0); // EC2 costs are at cluster level
    }

    try {
      const region = scanRegion();
      const vcpuQuote = await this.pricingService.quoteOnDemandPrice('AmazonECS', 'Fargate-vCPU-Hours:perCPU', region);
      const memoryQuote = await this.pricingService.quoteOnDemandPrice('AmazonECS', 'Fargate-GB-Hours:perGB', region);
      const vcpuPrice = vcpuQuote.price;
      const memoryPrice = memoryQuote.price;

      const cpuUnits = parseInt(cpu) / 1024; // Convert to vCPUs
      const memoryGB = parseInt(memory) / 1024; // Convert to GB

      const hourlyCost = cpuUnits * vcpuPrice + memoryGB * memoryPrice;
      return { price: hourlyCost * 24 * 30, source: combinedSource(vcpuQuote, memoryQuote) }; // Monthly cost
    } catch (error) {
      logger.warn('Failed to get Fargate pricing, using estimate', error);
      // Fallback pricing
      const cpuUnits = parseInt(cpu) / 1024;
      const memoryGB = parseInt(memory) / 1024;
      return legacyPrice((cpuUnits * 0.04048 + memoryGB * 0.004445) * 24 * 30);
    }
  }

  private async generateServiceRecommendations(
    service: ServiceAnalysis
  ): Promise<RightSizingRecommendation[]> {
    const recommendations: RightSizingRecommendation[] = [];

    // Underutilized service
    if (service.metrics.avgCPUUtilization < 20 && service.metrics.avgMemoryUtilization < 20) {
      if (service.runningCount > 1) {
        const recommendedCount = Math.max(1, Math.ceil(service.runningCount / 2));
        const savings = (service.monthlyCost * (service.runningCount - recommendedCount)) / service.runningCount;

        recommendations.push({
          resourceId: service.serviceName,
          resourceType: 'ECS Service',
          currentConfiguration: `${service.runningCount} tasks (${service.metrics.avgCPUUtilization.toFixed(1)}% CPU, ${service.metrics.avgMemoryUtilization.toFixed(1)}% Memory)`,
          recommendedConfiguration: `${recommendedCount} tasks - Reduce due to low utilization`,
          estimatedMonthlySavings: savings,
          priceSource: service.priceSource,
          confidence: 'high',
          reasoning: `Service ${service.serviceName} is underutilized with average CPU at ${service.metrics.avgCPUUtilization.toFixed(1)}% and memory at ${service.metrics.avgMemoryUtilization.toFixed(1)}%. Recommend reducing from ${service.runningCount} to ${recommendedCount} tasks.`,
          metrics: {
            avgCPU: service.metrics.avgCPUUtilization,
            avgMemory: service.metrics.avgMemoryUtilization,
            percentage: ((service.runningCount - recommendedCount) / service.runningCount) * 100,
            averageUtilization: (service.metrics.avgCPUUtilization + service.metrics.avgMemoryUtilization) / 2,
            peakUtilization: Math.max(service.metrics.maxCPUUtilization, service.metrics.maxMemoryUtilization),
          },
        });
      }
    }

    // Idle service (0 tasks)
    if (service.desiredCount === 0 && service.runningCount === 0) {
      recommendations.push({
        resourceId: service.serviceName,
        resourceType: 'ECS',
        currentConfiguration: `Service: ${service.serviceName}, desiredCount: 0, status: ${service.status}`,
        recommendedConfiguration: 'Delete unused service',
        estimatedMonthlySavings: 10,
        priceSource: 'legacy-table',
        confidence: 'high',
        reasoning: 'Service has 0 desired count and is not running any tasks. Consider deletion if no longer needed.',
        metrics: {
          cpuUtilization: 0,
          memoryUtilization: 0,
          networkUtilization: 0,
          storageUtilization: 0,
        },
      });
    }

    // Auto-scaling recommendation
    if (!service.autoScaling.enabled && service.runningCount > 3) {
      const recommendedMin = Math.max(1, Math.floor(service.runningCount / 2));
      recommendations.push({
        resourceId: service.serviceName,
        resourceType: 'ECS',
        currentConfiguration: `Service: ${service.serviceName}, taskCount: ${service.runningCount}, autoScaling: disabled`,
        recommendedConfiguration: `Enable auto-scaling with minCapacity: ${recommendedMin}, maxCapacity: ${service.runningCount}, targetCPU: 70%`,
        estimatedMonthlySavings: service.monthlyCost * 0.3,
        priceSource: service.priceSource,
        confidence: 'medium',
        reasoning: 'Service has multiple tasks without auto-scaling. Enable auto-scaling to optimize costs during low-traffic periods.',
        metrics: {
          cpuUtilization: service.metrics.avgCPUUtilization,
          memoryUtilization: service.metrics.avgMemoryUtilization,
          averageUtilization: (service.metrics.avgCPUUtilization + service.metrics.avgMemoryUtilization) / 2,
          peakUtilization: Math.max(service.metrics.maxCPUUtilization, service.metrics.maxMemoryUtilization),
        },
      });
    }

    return recommendations;
  }

  private async generateTaskRecommendations(task: TaskAnalysis): Promise<RightSizingRecommendation[]> {
    const recommendations: RightSizingRecommendation[] = [];

    // Over-provisioned CPU
    if (parseInt(task.cpu) > 2048 && task.metrics.avgCPUUtilization < 30) {
      const recommendedCPU = Math.max(256, Math.floor(parseInt(task.cpu) / 2));
      const savings = (task.monthlyCost * (parseInt(task.cpu) - recommendedCPU)) / parseInt(task.cpu);

      recommendations.push({
        resourceId: task.taskArn,
        resourceType: 'ECS',
        currentConfiguration: `CPU: ${task.cpu}, Memory: ${task.memory}, LaunchType: ${task.launchType}`,
        recommendedConfiguration: `CPU: ${recommendedCPU} - Reduce CPU allocation due to low utilization`,
        estimatedMonthlySavings: savings,
        priceSource: task.priceSource,
        confidence: 'medium',
        reasoning: `Task has ${task.cpu} CPU units but avg ${task.metrics.avgCPUUtilization.toFixed(1)}% utilization. Can reduce to ${recommendedCPU} units.`,
        metrics: {
          cpuUtilization: task.metrics.avgCPUUtilization,
          memoryUtilization: task.metrics.avgMemoryUtilization,
          averageUtilization: task.metrics.avgCPUUtilization,
          peakUtilization: task.metrics.avgCPUUtilization * 1.5,
        },
      });
    }

    return recommendations;
  }

  private detectServiceWaste(service: ServiceAnalysis): WasteDetectionResult | null {
    // Idle service
    if (service.desiredCount === 0 && service.runningCount === 0) {
      return {
        resourceId: service.serviceName,
        resourceType: 'ECS_SERVICE',
        wasteType: 'idle',
        severity: 'medium',
        estimatedMonthlyCost: 10,
        priceSource: 'legacy-table',
        description: `ECS service "${service.serviceName}" has 0 desired count and no running tasks`,
        recommendation: 'Delete the service if no longer needed, or update service if it was scaled down temporarily',
        autoRemediable: false,
      };
    }

    // Underutilized service
    if (
      service.metrics.avgCPUUtilization < 15 &&
      service.metrics.avgMemoryUtilization < 15 &&
      service.runningCount > 0
    ) {
      return {
        resourceId: service.serviceName,
        resourceType: 'ECS_SERVICE',
        wasteType: 'oversized',
        severity: 'medium',
        estimatedMonthlyCost: service.monthlyCost,
        priceSource: service.priceSource,
        description: `ECS service "${service.serviceName}" is significantly underutilized (CPU: ${service.metrics.avgCPUUtilization.toFixed(1)}%, Memory: ${service.metrics.avgMemoryUtilization.toFixed(1)}%)`,
        recommendation: 'Reduce task count, rightsize task definition (CPU/memory), or consider consolidating with other services',
        autoRemediable: false,
      };
    }

    return null;
  }
}

