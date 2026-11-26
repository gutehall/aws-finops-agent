import { AsyncLocalStorage } from "node:async_hooks";
import type { ClientConstructor, ScanContext } from "./context.js";

/**
 * The analyzers declare lazy client handles instead; each call resolves the client
 * from the ScanContext the registry runs the analyzer under.
 */
const scope = new AsyncLocalStorage<ScanContext>();

/** Run `fn` with `ctx` as the ScanContext for every client handle it touches. */
export function withScanContext<T>(ctx: ScanContext, fn: () => Promise<T>): Promise<T> {
  return scope.run(ctx, fn);
}

export function currentScanContext(): ScanContext {
  const ctx = scope.getStore();
  if (!ctx) throw new Error("No ScanContext: analyzer code must run inside withScanContext()");
  return ctx;
}

/** The current ScanContext, or undefined outside a scan. */
export function maybeScanContext(): ScanContext | undefined {
  return scope.getStore();
}

/** The active scan region (replaces `process.env.AWS_REGION` in copied code). */
export function scanRegion(): string {
  return currentScanContext().region;
}

/** A handle that forwards to `ctx.regional(Client)` of the current scan. */
export function regionalClient<T extends { destroy(): void }>(Client: ClientConstructor<T>): T {
  return handle(() => currentScanContext().regional(Client));
}

/** A handle that forwards to `ctx.global(Client, region)` of the current scan. */
export function globalClient<T extends { destroy(): void }>(Client: ClientConstructor<T>, region?: string): T {
  return handle(() => currentScanContext().global(Client, region));
}

function handle<T extends object>(resolve: () => T): T {
  return new Proxy({} as T, {
    get(_target, prop) {
      const client = resolve();
      const value: unknown = Reflect.get(client, prop, client);
      return typeof value === "function" ? (value as (...args: unknown[]) => unknown).bind(client) : value;
    },
  });
}
