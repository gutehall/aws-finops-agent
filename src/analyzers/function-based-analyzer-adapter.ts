/**
 * Function-Based Analyzer Adapter
 * 
 * Adapter to wrap function-based analyzers (from lambdas/analyzers/)
 * and make them compatible with the ServiceAnalyzer interface
 */

import {
  type ServiceAnalyzer,
  type ServiceAnalysisResult,
  type WasteDetectionResult,
  type RightSizingRecommendation,
} from '../types/dynamic-analysis.js';
import { type OptimizationRecommendation } from '../types/index.js';
import { logger } from '../utils/logger.js';

type AnalyzerFunction = () => Promise<OptimizationRecommendation[]>;

export class FunctionBasedAnalyzerAdapter implements ServiceAnalyzer {
  serviceName: string;
  version: string;
  enabled: boolean;
  priority: number;
  private analyzerFunction: AnalyzerFunction;

  constructor(
    serviceName: string,
    analyzerFunction: AnalyzerFunction,
    priority: number = 5
  ) {
    this.serviceName = serviceName;
    this.version = '1.0.0';
    this.enabled = true;
    this.priority = priority;
    this.analyzerFunction = analyzerFunction;
  }

  async analyze(): Promise<ServiceAnalysisResult> {
    const startTime = Date.now();
    
    try {
const recommendations = await this.analyzerFunction();
      
      // Convert OptimizationRecommendation[] to ServiceAnalysisResult
      const rightSizingRecommendations: RightSizingRecommendation[] = recommendations
        .filter(rec => rec.actionType === 'RESIZE' || rec.actionType === 'MODIFY')
        .map(rec => ({
          resourceId: rec.resourceId,
          resourceType: rec.resourceType,
          currentConfiguration: JSON.stringify(rec.currentConfiguration || {}),
          recommendedConfiguration: JSON.stringify(rec.recommendedConfiguration || {}),
          estimatedMonthlySavings: rec.estimatedMonthlySavings || 0,
          confidence: rec.confidence?.toLowerCase() as 'low' | 'medium' | 'high' || 'medium',
          reasoning: rec.reasoning || '',
          priceSource: rec.priceSource,
        }));

      const wasteDetected: WasteDetectionResult[] = recommendations
        .filter(rec => rec.actionType === 'TERMINATE')
        .map(rec => ({
          resourceId: rec.resourceId,
          resourceType: rec.resourceType,
          wasteType: 'unused' as const,
          severity: this.mapConfidenceToSeverity(rec.confidence),
          estimatedMonthlyCost: rec.estimatedMonthlySavings || 0,
          description: rec.reasoning || 'Resource appears to be unused',
          recommendation: rec.reasoning || 'Consider terminating this resource',
          autoRemediable: rec.autoExecutable || false,
          priceSource: rec.priceSource,
        }));

      const totalMonthlyCost = recommendations.reduce(
        (sum, rec) => sum + (rec.estimatedMonthlySavings || 0),
        0
      );

      const analysisTime = Date.now() - startTime;

      return {
        serviceName: this.serviceName,
        analyzed: true,
        resourceCount: recommendations.length,
        totalMonthlyCost,
        recommendations: rightSizingRecommendations,
        wasteDetected,
        metrics: {},
        analysisTime,
      };
    } catch (error) {
      const analysisTime = Date.now() - startTime;
      logger.error(`Error analyzing ${this.serviceName}`, error);
      
      return {
        serviceName: this.serviceName,
        analyzed: false,
        resourceCount: 0,
        totalMonthlyCost: 0,
        recommendations: [],
        wasteDetected: [],
        metrics: {},
        analysisTime,
        error: error instanceof Error ? error.message : 'Unknown error',
      };
    }
  }

  async detectWaste(): Promise<WasteDetectionResult[]> {
    try {
      const recommendations = await this.analyzerFunction();
      return recommendations
        .filter(rec => rec.actionType === 'TERMINATE')
        .map(rec => ({
          resourceId: rec.resourceId,
          resourceType: rec.resourceType,
          wasteType: 'unused' as const,
          severity: this.mapConfidenceToSeverity(rec.confidence),
          estimatedMonthlyCost: rec.estimatedMonthlySavings || 0,
          description: rec.reasoning || 'Resource appears to be unused',
          recommendation: rec.reasoning || 'Consider terminating this resource',
          autoRemediable: rec.autoExecutable || false,
          priceSource: rec.priceSource,
        }));
    } catch (error) {
      logger.error(`Error detecting waste for ${this.serviceName}`, error);
      return [];
    }
  }

  async getRightSizingRecommendations(): Promise<RightSizingRecommendation[]> {
    try {
      const recommendations = await this.analyzerFunction();
      return recommendations
        .filter(rec => rec.actionType === 'RESIZE' || rec.actionType === 'MODIFY')
        .map(rec => ({
          resourceId: rec.resourceId,
          resourceType: rec.resourceType,
          currentConfiguration: JSON.stringify(rec.currentConfiguration || {}),
          recommendedConfiguration: JSON.stringify(rec.recommendedConfiguration || {}),
          estimatedMonthlySavings: rec.estimatedMonthlySavings || 0,
          confidence: rec.confidence?.toLowerCase() as 'low' | 'medium' | 'high' || 'medium',
          reasoning: rec.reasoning || '',
          priceSource: rec.priceSource,
        }));
    } catch (error) {
      logger.error(`Error getting right-sizing recommendations for ${this.serviceName}`, error);
      return [];
    }
  }

  private mapConfidenceToSeverity(confidence?: string): 'low' | 'medium' | 'high' | 'critical' {
    const conf = confidence?.toUpperCase() || 'MEDIUM';
    if (conf === 'HIGH' || conf === 'CRITICAL') return 'high';
    if (conf === 'MEDIUM') return 'medium';
    return 'low';
  }
}

