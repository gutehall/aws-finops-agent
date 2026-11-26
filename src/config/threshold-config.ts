/**
 * Threshold Config
 *
 * Analyzer detection thresholds. The scan does not call SSM Parameter Store,
 * so only the defaults below apply.
 *
 *   import { thresholds } from '../../config/threshold-config.js';
 *   const limit = thresholds.get('data-transfer', 'cross-region-threshold-usd', 50);
 */

import { logger } from '../utils/logger.js';

// Canonical defaults used when SSM parameters are absent.
// These match the values previously hardcoded in individual analyzers.
export const THRESHOLD_DEFAULTS: Record<string, Record<string, number>> = {
  'data-transfer': {
    'cross-region-threshold-usd': 50,
    'inter-az-threshold-usd': 50,
    's3-egress-threshold-usd': 30,
    'cloudfront-origin-threshold-usd': 30,
  },
  'vpc': {
    'inter-az-cost-threshold-usd': 30,
  },
  'workspaces': {
    'idle-days-threshold': 30,
  },
  'secrets-manager': {
    'unused-days-threshold': 90,
    'cost-per-secret-per-month': 0.40,
  },
  'support': {
    'min-actionable-cost': 100,
  },
  'xray': {
    'high-sample-rate-threshold': 0.5,
  },
  'codebuild': {
    'cache-retention-days-threshold': 7,
    'large-cache-threshold-gb': 10,
  },
  'timestream': {
    'magnetic-retention-days-threshold': 730,
    'memory-retention-hours-threshold': 8766,
  },
  'directconnect': {
    'low-utilization-threshold-pct': 30,
    'very-low-utilization-threshold-pct': 5,
    'high-utilization-threshold-pct': 80,
    'idle-days-threshold': 30,
    'cost-per-gbps-per-month': 220,
  },
  'networking': {
    'nat-gateway-idle-threshold-usd': 5,
    'vpc-peering-transfer-threshold-usd': 100,
    'transit-gateway-idle-threshold-usd': 50,
  },
  'network-routing': {
    'nat-bytes-threshold': 1073741824, // 1 GB
    'nat-cost-threshold-usd': 50,
  },
  'route53': {
    'hosted-zone-idle-queries': 1000,
    'health-check-cost-per-month': 0.75,
  },
  'datasync': {
    'cost-per-gb': 0.0125,
    'high-failure-rate-threshold-pct': 50,
    'min-executions-for-failure-rate': 5,
  },
  'app-runner': {
    'cost-per-vcpu-hour': 0.064,
    'idle-requests-threshold': 0,
    'over-provisioned-vcpu-threshold': 4,
    'over-provisioned-requests-threshold': 10000,
  },
  'mwaa': {
    'low-utilization-threshold-pct': 10,
  },
  'app-mesh': {
    'envoy-overhead-per-node-monthly': 5,
  },
};

class ThresholdConfigService {
  /**
   * Get a threshold value.
   *
   * @param service   e.g. 'data-transfer'
   * @param name      e.g. 'cross-region-threshold-usd'
   * @param fallback  hardcoded default if THRESHOLD_DEFAULTS has no value
   */
  get(service: string, name: string, fallback?: number): number {
    const value = THRESHOLD_DEFAULTS[service]?.[name];
    if (value !== undefined) return value;
    if (fallback !== undefined) return fallback;
    logger.warn(`[ThresholdConfig] No value found for ${service}/${name}, returning 0`);
    return 0;
  }

  /** Get all thresholds for a service. */
  getAll(service: string): Record<string, number> {
    return { ...THRESHOLD_DEFAULTS[service] };
  }
}

/** Singleton threshold config. Import this in analyzers. */
export const thresholds = new ThresholdConfigService();
