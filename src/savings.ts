import type { ServiceAnalysisResult } from "./types/dynamic-analysis.js";

export interface SavingsTotals {
  /** Monthly cost of idle, orphaned, and unused resources. */
  waste: number;
  /** Monthly savings from resizing or reconfiguring resources. */
  rightSizing: number;
  /** Monthly savings from reservations and Savings Plans. Never added to waste. */
  commitment: number;
}

/** Sum monthly savings by kind. Commitment purchases stay in their own total. */
export function summarizeSavings(results: readonly ServiceAnalysisResult[]): SavingsTotals {
  const totals: SavingsTotals = { waste: 0, rightSizing: 0, commitment: 0 };
  for (const result of results) {
    for (const waste of result.wasteDetected) totals.waste += waste.estimatedMonthlyCost;
    for (const rec of result.recommendations) {
      if (rec.commitment) totals.commitment += rec.estimatedMonthlySavings;
      else totals.rightSizing += rec.estimatedMonthlySavings;
    }
  }
  return totals;
}
