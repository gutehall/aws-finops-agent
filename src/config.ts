/**
 * Scan configuration. The single owner of the values the analyzers read
 * through `getConfig`. The scan reads this local table and never calls SSM
 * Parameter Store or Secrets Manager.
 */

const CONFIG: Readonly<Record<string, string>> = {
  ENABLE_DYNAMIC_PRICING: "true",
  EC2_METRICS_WINDOW_DAYS: "30",
};

/** The configured value for `key`, or undefined for any key not in the table. */
export function getConfig(key: string): Promise<string | undefined> {
  return Promise.resolve(Object.hasOwn(CONFIG, key) ? CONFIG[key] : undefined);
}
