/**
 * Savings Plans Service
 *
 * Fetches active AWS Savings Plans and determines coverage for EC2 instances.
 * Used by the EC2 analyzer to avoid recommending Reserved Instances for
 * workloads already covered by a Savings Plan.
 */

import {
  SavingsplansClient,
  DescribeSavingsPlansCommand,
  type SavingsPlan,
} from '@aws-sdk/client-savingsplans';
import { logger } from '../utils/logger.js';
import { globalClient } from '../aws/scan-scope.js';

export interface SavingsPlanCoverage {
  /** 0–100 — percent of on-demand cost covered by active Savings Plans */
  coveragePercent: number;
  /** Human-readable description of the covering plan(s), empty when uncovered */
  coveredBy: string;
}

export class SavingsPlansService {
  private client: SavingsplansClient;
  /** Lazily loaded; null means not yet fetched */
  private cachedPlans: SavingsPlan[] | null = null;

  constructor() {
    // Savings Plans is a global service served from us-east-1
    this.client = globalClient(SavingsplansClient);
  }

  /**
   * Returns coverage for a given instance type in a given region.
   *
   * Coverage rules:
   *  - Compute SP: covers all EC2 regardless of family/region → 100%
   *  - EC2Instance SP: covers instances in the matching family AND region → 100%
   *  - No matching plan → 0%
   *
   * Note: this is a conservative estimate based on plan existence. Partial
   * commitment utilization is not modelled here — we rely on plan type matching.
   */
  async getCoverageForInstance(
    instanceType: string,
    region: string
  ): Promise<SavingsPlanCoverage> {
    const plans = await this.getActivePlans();

    const instanceFamily = instanceType.split('.')[0]!; // e.g. 'm5' from 'm5.xlarge'

    const coveringPlans: string[] = [];

    for (const plan of plans) {
      const type = plan.savingsPlanType;

      if (type === 'Compute') {
        // Compute SP covers all EC2 (and Fargate/Lambda) unconditionally
        coveringPlans.push(`Compute SP (${plan.savingsPlanId ?? 'unknown'})`);
      } else if (type === 'EC2Instance') {
        // EC2Instance SP covers a specific family in a specific region
        const planFamily = plan.ec2InstanceFamily ?? '';
        const planRegion = plan.region ?? '';
        if (
          planFamily.toLowerCase() === instanceFamily.toLowerCase() &&
          planRegion === region
        ) {
          coveringPlans.push(
            `EC2Instance SP ${planFamily} ${planRegion} (${plan.savingsPlanId ?? 'unknown'})`
          );
        }
      }
      // SageMaker SP does not cover EC2 — skip
    }

    if (coveringPlans.length === 0) {
      return { coveragePercent: 0, coveredBy: '' };
    }

    return {
      coveragePercent: 100,
      coveredBy: coveringPlans.join(', '),
    };
  }

  private async getActivePlans(): Promise<SavingsPlan[]> {
    if (this.cachedPlans !== null) {
      return this.cachedPlans;
    }

    try {
      const response = await this.client.send(
        new DescribeSavingsPlansCommand({ states: ['active'] })
      );
      this.cachedPlans = response.savingsPlans ?? [];
      logger.info(`[SavingsPlansService] Found ${this.cachedPlans.length} active Savings Plan(s)`);
    } catch (error) {
      // Without savingsplans:DescribeSavingsPlans the account simply shows no coverage.
      if (isAccessDenied(error)) {
        logger.info('[SavingsPlansService] No access to Savings Plans — assuming no coverage');
      } else {
        logger.warn('[SavingsPlansService] Could not fetch Savings Plans — assuming no coverage:', error);
      }
      this.cachedPlans = [];
    }

    return this.cachedPlans;
  }
}

function isAccessDenied(error: unknown): boolean {
  const name = (error as { name?: unknown } | null)?.name;
  return name === 'AccessDeniedException' || name === 'AccessDenied' || name === 'UnauthorizedOperation';
}
