/**
 * AWS X-Ray Analyzer
 *
 * Analyzes X-Ray sampling rules and retention for cost optimization
 */

import {
  XRayClient,
  GetSamplingRulesCommand,
  GetSamplingStatisticSummariesCommand,
} from '@aws-sdk/client-xray';
import { type OptimizationRecommendation } from '../../types/index.js';
import { logger } from '../../utils/logger.js';
import { thresholds } from '../../config/threshold-config.js';
import { regionalClient } from '../../aws/scan-scope.js';

const client = regionalClient(XRayClient);

const SVC = 'xray';
const DEFAULT_SAMPLE_RATE = 0.05;
const HIGH_SAMPLE_RATE_THRESHOLD = () => thresholds.get(SVC, 'high-sample-rate-threshold', 0.5);

export async function analyzeXRay(): Promise<OptimizationRecommendation[]> {
  logger.info('Starting X-Ray analysis');

  try {
    const recommendations: OptimizationRecommendation[] = [];

    const rulesRes = await client.send(new GetSamplingRulesCommand({}));
    const rules = rulesRes.SamplingRuleRecords || [];

    const customRules = rules.filter(r =>
      r.SamplingRule?.RuleName && !r.SamplingRule.RuleName.startsWith('Default')
    );

    for (const record of customRules) {
      const rule = record.SamplingRule;
      if (!rule || !rule.RuleARN) continue;

      const rate = rule.FixedRate ?? (rule as { Percent?: number }).Percent ?? 0;
      if (rate > HIGH_SAMPLE_RATE_THRESHOLD()) {
        recommendations.push({
          resourceId: rule.RuleARN,
          resourceType: 'XRAY',
          actionType: 'MODIFY',
          estimatedMonthlySavings: 20,
          confidence: 'MEDIUM',
          reasoning: `X-Ray sampling rule "${rule.RuleName}" has high sample rate (${rate}). Consider reducing to ${DEFAULT_SAMPLE_RATE} for cost savings.`,
          autoExecutable: false,
          currentConfiguration: { fixedRate: rule.FixedRate, percent: (rule as { Percent?: number }).Percent },
          recommendedConfiguration: { fixedRate: DEFAULT_SAMPLE_RATE },
          tags: {},
        });
      }
    }

    try {
      const statsRes = await client.send(new GetSamplingStatisticSummariesCommand({}));
      const summaries = statsRes.SamplingStatisticSummaries || [];
      const totalRequests = summaries.reduce((s, x) => s + (x.RequestCount || 0), 0);
      const totalSampled = summaries.reduce((s, x) => s + (x.SampledCount || 0), 0);
      const effectiveRate = totalRequests > 0 ? totalSampled / totalRequests : 0;

      if (effectiveRate > HIGH_SAMPLE_RATE_THRESHOLD() && totalRequests > 1000000) {
        recommendations.push({
          resourceId: 'X-Ray-Sampling',
          resourceType: 'XRAY',
          actionType: 'MODIFY',
          estimatedMonthlySavings: 50,
          confidence: 'MEDIUM',
          reasoning: `X-Ray is sampling ~${(effectiveRate * 100).toFixed(1)}% of ${(totalRequests / 1e6).toFixed(1)}M requests. High volume + high sampling increases costs. Consider rule-based sampling.`,
          autoExecutable: false,
          currentConfiguration: { effectiveRate, totalRequests },
          recommendedConfiguration: { targetRate: DEFAULT_SAMPLE_RATE },
          tags: {},
        });
      }
    } catch (err) {
    // Best effort: ignore this failure.
}

    logger.info('X-Ray analysis complete', { recommendations: recommendations.length });
    return recommendations;
  } catch (error) {
    logger.error('X-Ray analysis failed', error);
    return [];
  }
}
