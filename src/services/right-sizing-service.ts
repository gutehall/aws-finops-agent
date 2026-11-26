/**
 * Right-Sizing Service
 * 
 * Provides sophisticated algorithms for right-sizing AWS resources
 * based on utilization metrics and cost optimization
 */

import { logger } from '../utils/logger.js';

export interface UtilizationMetrics {
  avgCpu: number;
  maxCpu: number;
  minCpu: number;
  avgMemory: number;
  maxMemory: number;
  minMemory: number;
  avgNetworkIn?: number;
  avgNetworkOut?: number;
  sampleCount: number;
  timeRangeDays: number;
}

export interface RightSizingRecommendation {
  currentSize: string | number;
  recommendedSize: string | number;
  confidence: 'HIGH' | 'MEDIUM' | 'LOW';
  reasoning: string;
  estimatedSavings: number;
  estimatedSavingsPercentage: number;
  riskLevel: 'LOW' | 'MEDIUM' | 'HIGH';
}

export interface InstanceTypeInfo {
  vCpus: number;
  memoryGB: number;
  networkPerformance: string;
  costPerMonth: number;
}

export class RightSizingService {
  /**
   * Right-size based on CPU and Memory utilization
   */
  async rightSizeComputeResource(
    currentSize: string | number,
    metrics: UtilizationMetrics,
    availableSizes: InstanceTypeInfo[],
    headroomPercent: number = 30
  ): Promise<RightSizingRecommendation | null> {
    // Calculate required resources with headroom
    const requiredCpu = metrics.maxCpu * (1 + headroomPercent / 100);
    const requiredMemory = metrics.maxMemory * (1 + headroomPercent / 100);

    // Find current instance info
    const currentInstance = availableSizes.find(s => 
      s.vCpus === currentSize || s.memoryGB === currentSize || s.costPerMonth === currentSize
    );

    if (!currentInstance) {
      logger.warn(`Current size ${currentSize} not found in available sizes`);
      return null;
    }

    // Find best matching instance
    const recommended = this.findBestInstance(
      requiredCpu,
      requiredMemory,
      availableSizes,
      currentInstance
    );

    if (!recommended || recommended.costPerMonth >= currentInstance.costPerMonth) {
      return null; // No better option found
    }

    const savings = currentInstance.costPerMonth - recommended.costPerMonth;
    const savingsPercentage = (savings / currentInstance.costPerMonth) * 100;

    // Calculate confidence based on metrics quality
    const confidence = this.calculateConfidence(metrics, requiredCpu, requiredMemory, recommended);

    // Calculate risk level
    const riskLevel = this.calculateRiskLevel(metrics, currentInstance, recommended);

    return {
      currentSize: currentSize,
      recommendedSize: recommended.vCpus || recommended.memoryGB || recommended.costPerMonth,
      confidence,
      reasoning: this.generateReasoning(metrics, currentInstance, recommended, savingsPercentage),
      estimatedSavings: savings,
      estimatedSavingsPercentage: savingsPercentage,
      riskLevel,
    };
  }

  /**
   * Right-size based on node count (for clusters)
   */
  async rightSizeCluster(
    currentNodeCount: number,
    metrics: UtilizationMetrics,
    costPerNode: number,
    minNodes: number = 1,
    maxNodes?: number
  ): Promise<RightSizingRecommendation | null> {
    // Calculate optimal node count with headroom
    const cpuBasedNodes = Math.ceil(currentNodeCount * (metrics.maxCpu / 100) * 1.3);
    const memoryBasedNodes = Math.ceil(currentNodeCount * (metrics.maxMemory / 100) * 1.3);
    const recommendedNodes = Math.max(
      minNodes,
      Math.min(cpuBasedNodes, memoryBasedNodes, maxNodes || Infinity)
    );

    if (recommendedNodes >= currentNodeCount) {
      return null; // No downsizing opportunity
    }

    const currentCost = currentNodeCount * costPerNode;
    const recommendedCost = recommendedNodes * costPerNode;
    const savings = currentCost - recommendedCost;
    const savingsPercentage = (savings / currentCost) * 100;

    // Only recommend if savings are significant
    if (savingsPercentage < 10 || savings < 20) {
      return null;
    }

    const confidence = this.calculateClusterConfidence(metrics, currentNodeCount, recommendedNodes);
    const riskLevel = this.calculateClusterRisk(metrics, currentNodeCount, recommendedNodes);

    return {
      currentSize: currentNodeCount,
      recommendedSize: recommendedNodes,
      confidence,
      reasoning: this.generateClusterReasoning(metrics, currentNodeCount, recommendedNodes, savingsPercentage),
      estimatedSavings: savings,
      estimatedSavingsPercentage: savingsPercentage,
      riskLevel,
    };
  }

  /**
   * Find best instance type based on requirements
   */
  private findBestInstance(
    requiredCpu: number,
    requiredMemory: number,
    availableSizes: InstanceTypeInfo[],
    currentInstance: InstanceTypeInfo
  ): InstanceTypeInfo | null {
    // Filter instances that meet requirements
    const suitable = availableSizes.filter(s =>
      s.vCpus >= requiredCpu && s.memoryGB >= requiredMemory
    );

    if (suitable.length === 0) {
      return null;
    }

    // Find the cheapest suitable instance
    const cheapest = suitable.reduce((best, current) =>
      current.costPerMonth < best.costPerMonth ? current : best
    );

    // Only recommend if it's cheaper than current
    if (cheapest.costPerMonth >= currentInstance.costPerMonth) {
      return null;
    }

    return cheapest;
  }

  /**
   * Calculate confidence level
   */
  private calculateConfidence(
    metrics: UtilizationMetrics,
    requiredCpu: number,
    requiredMemory: number,
    recommended: InstanceTypeInfo
  ): 'HIGH' | 'MEDIUM' | 'LOW' {
    // High confidence if:
    // - Good sample size (> 500 data points)
    // - Low variance in metrics
    // - Recommended instance has good headroom (20-40%)
    const cpuVariance = metrics.maxCpu - metrics.minCpu;
    const memoryVariance = metrics.maxMemory - metrics.minMemory;
    const cpuHeadroom = ((recommended.vCpus - requiredCpu) / requiredCpu) * 100;
    const memoryHeadroom = ((recommended.memoryGB - requiredMemory) / requiredMemory) * 100;

    if (
      metrics.sampleCount > 500 &&
      cpuVariance < 30 &&
      memoryVariance < 30 &&
      cpuHeadroom >= 20 && cpuHeadroom <= 40 &&
      memoryHeadroom >= 20 && memoryHeadroom <= 40
    ) {
      return 'HIGH';
    }

    if (
      metrics.sampleCount > 200 &&
      cpuVariance < 50 &&
      memoryHeadroom >= 15 && memoryHeadroom <= 50
    ) {
      return 'MEDIUM';
    }

    return 'LOW';
  }

  /**
   * Calculate risk level
   */
  private calculateRiskLevel(
    metrics: UtilizationMetrics,
    current: InstanceTypeInfo,
    recommended: InstanceTypeInfo
  ): 'LOW' | 'MEDIUM' | 'HIGH' {
    const cpuReduction = ((current.vCpus - recommended.vCpus) / current.vCpus) * 100;
    const memoryReduction = ((current.memoryGB - recommended.memoryGB) / current.memoryGB) * 100;

    // High risk if reducing by > 50% or if current utilization is close to max
    if (cpuReduction > 50 || memoryReduction > 50) {
      return 'HIGH';
    }

    if (metrics.maxCpu > 90 || metrics.maxMemory > 90) {
      return 'HIGH';
    }

    if (cpuReduction > 30 || memoryReduction > 30 || metrics.maxCpu > 80) {
      return 'MEDIUM';
    }

    return 'LOW';
  }

  /**
   * Calculate confidence for cluster right-sizing
   */
  private calculateClusterConfidence(
    metrics: UtilizationMetrics,
    currentNodes: number,
    recommendedNodes: number
  ): 'HIGH' | 'MEDIUM' | 'LOW' {
    const reductionPercent = ((currentNodes - recommendedNodes) / currentNodes) * 100;
    const cpuVariance = metrics.maxCpu - metrics.minCpu;

    if (reductionPercent <= 30 && cpuVariance < 20 && metrics.sampleCount > 500) {
      return 'HIGH';
    }

    if (reductionPercent <= 50 && metrics.sampleCount > 200) {
      return 'MEDIUM';
    }

    return 'LOW';
  }

  /**
   * Calculate risk for cluster right-sizing
   */
  private calculateClusterRisk(
    metrics: UtilizationMetrics,
    currentNodes: number,
    recommendedNodes: number
  ): 'LOW' | 'MEDIUM' | 'HIGH' {
    const reductionPercent = ((currentNodes - recommendedNodes) / currentNodes) * 100;

    if (reductionPercent > 50 || metrics.maxCpu > 85) {
      return 'HIGH';
    }

    if (reductionPercent > 30 || metrics.maxCpu > 75) {
      return 'MEDIUM';
    }

    return 'LOW';
  }

  /**
   * Generate reasoning for instance right-sizing
   */
  private generateReasoning(
    metrics: UtilizationMetrics,
    current: InstanceTypeInfo,
    recommended: InstanceTypeInfo,
    savingsPercentage: number
  ): string {
    return `Current instance (${current.vCpus} vCPU, ${current.memoryGB}GB) is oversized. ` +
           `Average CPU: ${metrics.avgCpu.toFixed(1)}%, Max: ${metrics.maxCpu.toFixed(1)}%. ` +
           `Average Memory: ${metrics.avgMemory.toFixed(1)}%, Max: ${metrics.maxMemory.toFixed(1)}%. ` +
           `Recommended: ${recommended.vCpus} vCPU, ${recommended.memoryGB}GB instance would save ` +
           `$${(current.costPerMonth - recommended.costPerMonth).toFixed(2)}/month (${savingsPercentage.toFixed(1)}% savings).`;
  }

  /**
   * Generate reasoning for cluster right-sizing
   */
  private generateClusterReasoning(
    metrics: UtilizationMetrics,
    currentNodes: number,
    recommendedNodes: number,
    savingsPercentage: number
  ): string {
    return `Cluster is oversized with ${currentNodes} nodes. ` +
           `Average CPU: ${metrics.avgCpu.toFixed(1)}%, Max: ${metrics.maxCpu.toFixed(1)}%. ` +
           `Average Memory: ${metrics.avgMemory.toFixed(1)}%, Max: ${metrics.maxMemory.toFixed(1)}%. ` +
           `Right-sizing to ${recommendedNodes} nodes would save ${savingsPercentage.toFixed(1)}% while maintaining ` +
           `adequate capacity for peak loads.`;
  }

  /**
   * Suggest instance family migration (e.g., t3 to m5 for better performance)
   */
  async suggestInstanceFamilyMigration(
    currentFamily: string,
    metrics: UtilizationMetrics,
    availableFamilies: string[]
  ): Promise<string | null> {
    // Analyze if instance is CPU-bound or memory-bound
    const cpuUtilization = metrics.avgCpu;
    const memoryUtilization = metrics.avgMemory;

    // If CPU is high but memory is low, might benefit from compute-optimized (C family)
    if (cpuUtilization > 70 && memoryUtilization < 50 && availableFamilies.includes('c')) {
      return 'c'; // Compute-optimized
    }

    // If memory is high but CPU is low, might benefit from memory-optimized (R family)
    if (memoryUtilization > 70 && cpuUtilization < 50 && availableFamilies.includes('r')) {
      return 'r'; // Memory-optimized
    }

    // If both are balanced, general purpose (M family) is usually best
    if (cpuUtilization < 70 && memoryUtilization < 70 && availableFamilies.includes('m')) {
      return 'm'; // General purpose
    }

    return null;
  }
}

/**
 * Convenience function for right-sizing
 */
export async function rightSizeResource(
  currentSize: string | number,
  metrics: UtilizationMetrics,
  availableSizes: InstanceTypeInfo[]
): Promise<RightSizingRecommendation | null> {
  const service = new RightSizingService();
  return service.rightSizeComputeResource(currentSize, metrics, availableSizes);
}

