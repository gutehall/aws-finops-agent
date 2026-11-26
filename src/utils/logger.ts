/**
 * Minimal logger for the analyzers.
 *
 * Writes to stderr so the CLI's stdout stays clean, and defaults to `warn` so
 * progress output is not drowned out. Set LOG_LEVEL=info|warn|error|silent.
 */

export type LogContext = Record<string, unknown>;

export interface Logger {
  info: (message: string, context?: unknown) => void;
  warn: (message: string, context?: unknown) => void;
  error: (message: string, error?: unknown, context?: unknown) => void;
  child: (context: LogContext) => Logger;
}

const LEVELS = { info: 10, warn: 20, error: 30, silent: 100 } as const;
type Level = keyof typeof LEVELS;

function threshold(): number {
  const level = (process.env.LOG_LEVEL ?? "warn").toLowerCase();
  return level in LEVELS ? LEVELS[level as Level] : LEVELS.warn;
}

function describe(value: unknown): string {
  if (value === undefined) return "";
  if (value instanceof Error) return ` ${value.name}: ${value.message}`;
  if (typeof value === "string") return ` ${value}`;
  try {
    return ` ${JSON.stringify(value, (_k, v: unknown) => (v instanceof Error ? `${v.name}: ${v.message}` : v))}`;
  } catch {
    return ` ${Object.prototype.toString.call(value)}`;
  }
}

function write(level: Level, message: string, parts: unknown[]): void {
  if (LEVELS[level] < threshold()) return;
  process.stderr.write(`[${level}] ${message}${parts.map(describe).join("")}\n`);
}

function createLogger(base?: LogContext): Logger {
  return {
    info: (message, context) => write("info", message, [context, base]),
    warn: (message, context) => write("warn", message, [context, base]),
    error: (message, error, context) => write("error", message, [error, context, base]),
    child: (context) => createLogger({ ...base, ...context }),
  };
}

export const logger: Logger = createLogger();

export default logger;
