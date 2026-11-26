/**
 * LLM client for self-hosted models only: Ollama or an OpenAI-compatible server.
 * There is no cloud provider and no API key, by design. Same contract as aws-arch-agent.
 */
import { logger } from "./utils/logger.js";

/** A stalled model must not hang a scan; a local model answering a full batch can take minutes. */
export const DEFAULT_LLM_TIMEOUT_S = 300;
/** Room for a full batch of verdicts, so the reply is not cut off into invalid JSON. */
export const MAX_REPLY_TOKENS = 4096;
/** Ollama silently cuts a prompt longer than its context; its own default is far too small. */
export const DEFAULT_OLLAMA_NUM_CTX = 24576;
/** Characters per token when sizing a prompt (llama3 measured about 4; 3.5 leaves room). */
const CHARS_PER_TOKEN = 3.5;
const SHOW_TIMEOUT_MS = 10_000;
const LOCAL_PROBE_TIMEOUT_MS = 1_000;

export const LOCAL_OLLAMA = "http://localhost:11434";
export const DEFAULT_OLLAMA_MODEL = "llama3:8b";
/** Any of these means the user chose a model server; otherwise a local Ollama is probed. */
export const CONFIG_VARS = ["OLLAMA_HOST", "OLLAMA_MODEL", "LLM_BASE_URL", "LLM_MODEL", "LLM_PROVIDER"] as const;
export const NOT_CONFIGURED =
  "no LLM configured: set OLLAMA_HOST or LLM_BASE_URL, or run Ollama on localhost:11434";

export type LLMStatus = "ok" | "fallback" | "skipped" | "invalid" | "partial";

/** What one LLM call, or one whole run, did. A failed call keeps the prompt as its text. */
export interface LLMResult {
  text: string;
  status: LLMStatus;
  provider?: string;
  model?: string;
  /** Never includes exception text. */
  reason?: string;
}

export const NO_LLM: LLMResult = { text: "", status: "skipped", reason: "--no-llm" };
export const NO_CALL: LLMResult = { text: "", status: "skipped", reason: "no LLM call made" };

/** The one status line the terminal summary and the report print. */
export function resultLine(result: LLMResult): string {
  if (result.status === "ok") return `LLM: ${result.provider}/${result.model} responded`;
  return `LLM: ${result.status} (${result.reason})`;
}

/**
 * One run-level result with no text: the first non-ok call, otherwise the first ok call.
 * With allowPartial, some ok and some failed calls are `partial`. No calls at all is NO_CALL.
 */
export function aggregateResults(results: readonly LLMResult[], allowPartial = false): LLMResult {
  if (results.length === 0) return NO_CALL;
  const ok = results.filter((r) => r.status === "ok");
  const failed = results.filter((r) => r.status !== "ok");
  if (allowPartial && ok.length > 0 && failed.length > 0) {
    return {
      text: "",
      status: "partial",
      provider: ok[0]!.provider,
      model: ok[0]!.model,
      reason: `${ok.length} of ${results.length} calls answered; ${failed[0]!.reason}`,
    };
  }
  return { ...(failed[0] ?? results[0]!), text: "" };
}

type Env = Readonly<Record<string, string | undefined>>;
type Fetch = typeof fetch;

/** LLM_TIMEOUT_S when it is a positive number of seconds, otherwise the default. */
export function llmTimeoutS(env: Env = process.env): number {
  const raw = (env.LLM_TIMEOUT_S ?? "").trim();
  if (!raw) return DEFAULT_LLM_TIMEOUT_S;
  const value = Number(raw);
  if (Number.isFinite(value) && value > 0) return value;
  logger.warn(`Ignoring LLM_TIMEOUT_S=${JSON.stringify(raw)}: not a positive number of seconds`);
  return DEFAULT_LLM_TIMEOUT_S;
}

/** OLLAMA_NUM_CTX when it is a positive whole number, otherwise the default. */
export function ollamaNumCtx(env: Env = process.env): number {
  const raw = (env.OLLAMA_NUM_CTX ?? "").trim();
  if (!raw) return DEFAULT_OLLAMA_NUM_CTX;
  if (/^\d+$/.test(raw) && Number(raw) > 0) return Number(raw);
  logger.warn(`Ignoring OLLAMA_NUM_CTX=${JSON.stringify(raw)}: not a positive whole number`);
  return DEFAULT_OLLAMA_NUM_CTX;
}

/**
 * One local Ollama answers one request at a time and queues the rest, so parallel callers
 * would spend their timeout waiting in its queue. Every call takes its turn here instead.
 */
let turn: Promise<unknown> = Promise.resolve();
function takeTurn<T>(call: () => Promise<T>): Promise<T> {
  const next = turn.then(call, call);
  turn = next.catch(() => undefined);
  return next;
}

export interface CompleteOptions {
  /** Ask Ollama for a JSON body (`format: json`); the caller still parses it. */
  json?: boolean;
  /** Called when this call's turn starts, so progress names the call in flight. */
  onStart?: () => void;
}

/** Calls the configured self-hosted model. Building a client probes nothing. */
export class LLMClient {
  readonly provider: string;
  readonly ollamaHost: string;
  readonly ollamaNumCtx: number;
  readonly selfhostedUrl: string;
  readonly selfhostedModel: string;
  #ollamaModel: Promise<string> | undefined;
  #contextTokens: number | undefined;
  #localModels: Promise<string[]> | undefined;

  constructor(
    private readonly env: Env = process.env,
    private readonly fetchImpl: Fetch = fetch,
  ) {
    this.provider = (env.LLM_PROVIDER ?? "ollama").trim().toLowerCase() || "ollama";
    this.ollamaHost = (env.OLLAMA_HOST ?? "").trim() || LOCAL_OLLAMA;
    this.ollamaNumCtx = ollamaNumCtx(env);
    this.selfhostedUrl = (env.LLM_BASE_URL ?? "").trim();
    this.selfhostedModel = (env.LLM_MODEL ?? "").trim();
  }

  /** The models a local Ollama has pulled; empty when none answers. Asked once per client. */
  localOllamaModels(): Promise<string[]> {
    this.#localModels ??= (async () => {
      try {
        const response = await this.fetchImpl(`${LOCAL_OLLAMA}/api/tags`, {
          signal: AbortSignal.timeout(LOCAL_PROBE_TIMEOUT_MS),
        });
        if (!response.ok) return [];
        const body = (await response.json()) as { models?: unknown };
        const models = Array.isArray(body.models) ? (body.models as unknown[]) : [];
        return models
          .map((m) => (m && typeof m === "object" ? (m as { name?: unknown }).name : undefined))
          .filter((name): name is string => typeof name === "string" && name.length > 0);
      } catch {
        return []; // not running, refused, not Ollama: no LLM
      }
    })();
    return this.#localModels;
  }

  /** True when the environment names a model server, or a local Ollama answers with a model. */
  async configured(): Promise<boolean> {
    if (CONFIG_VARS.some((name) => (this.env[name] ?? "").trim())) return true;
    return (await this.localOllamaModels()).length > 0;
  }

  /** OLLAMA_MODEL, else llama3:8b when the local Ollama has it (or is not asked), else its first chat model. */
  ollamaModel(): Promise<string> {
    this.#ollamaModel ??= (async () => {
      const named = (this.env.OLLAMA_MODEL ?? "").trim();
      if (named) return named;
      if ((this.env.OLLAMA_HOST ?? "").trim()) return DEFAULT_OLLAMA_MODEL;
      const local = await this.localOllamaModels();
      if (local.length === 0 || local.includes(DEFAULT_OLLAMA_MODEL)) return DEFAULT_OLLAMA_MODEL;
      // An embedding model cannot answer a chat request.
      return local.find((name) => !name.toLowerCase().includes("embed")) ?? DEFAULT_OLLAMA_MODEL;
    })();
    return this.#ollamaModel;
  }

  /**
   * The context Ollama really runs: OLLAMA_NUM_CTX capped at the model's trained context from
   * /api/show. Undefined for a self-hosted server, which does not say. Asked again until known.
   */
  async contextTokens(): Promise<number | undefined> {
    if (this.provider !== "ollama") return undefined;
    if (this.#contextTokens !== undefined) return this.#contextTokens;
    const trained = await this.#trainedContext(await this.ollamaModel());
    if (trained === undefined) return this.ollamaNumCtx;
    this.#contextTokens = Math.min(this.ollamaNumCtx, trained);
    return this.#contextTokens;
  }

  /** The longest prompt, in characters, that leaves the model room to reply; at most cap. */
  async promptChars(cap: number): Promise<number> {
    if (!(await this.configured())) return cap;
    const tokens = await this.contextTokens();
    if (tokens === undefined) return cap;
    const reply = Math.min(MAX_REPLY_TOKENS, Math.floor(tokens / 4));
    return Math.max(Math.min(cap, Math.floor((tokens - reply) * CHARS_PER_TOKEN)), 0);
  }

  /** Send one prompt. A failure returns the prompt as its text and a reason without exception text. */
  async complete(prompt: string, system: string, options: CompleteOptions = {}): Promise<LLMResult> {
    if (!(await this.configured())) return { text: prompt, status: "skipped", reason: NOT_CONFIGURED };
    if (this.provider !== "ollama" && this.provider !== "selfhosted") {
      // No fall-through: a leftover setting must not send the prompt somewhere unexpected.
      logger.warn(`Unsupported LLM_PROVIDER: ${this.provider}`);
      return { text: prompt, status: "fallback", reason: "unsupported LLM_PROVIDER, use ollama or selfhosted" };
    }
    return takeTurn(() => {
      options.onStart?.();
      return this.provider === "ollama"
        ? this.#ollama(prompt, system, options.json ?? false)
        : this.#selfhosted(prompt, system);
    });
  }

  async #ollama(prompt: string, system: string, json: boolean): Promise<LLMResult> {
    const model = await this.ollamaModel();
    try {
      const body = await this.#post(`${this.ollamaHost}/api/chat`, {
        model,
        messages: [
          { role: "system", content: system },
          { role: "user", content: prompt },
        ],
        options: { num_ctx: await this.contextTokens() },
        stream: false,
        ...(json ? { format: "json" } : {}),
      });
      const reply = (body as { message?: { content?: unknown } } | null)?.message?.content;
      return fromReply(reply, prompt, "ollama", model, "Ollama");
    } catch (error) {
      logger.warn("Ollama request failed:", error);
      return { text: prompt, status: "fallback", provider: "ollama", model, reason: "Ollama request failed" };
    }
  }

  /** vLLM, llama.cpp, LM Studio, LocalAI: anything serving /chat/completions. */
  async #selfhosted(prompt: string, system: string): Promise<LLMResult> {
    const model = this.selfhostedModel;
    if (!this.selfhostedUrl) return { text: prompt, status: "fallback", provider: "selfhosted", model, reason: "LLM_BASE_URL not set" };
    if (!model) return { text: prompt, status: "fallback", provider: "selfhosted", reason: "LLM_MODEL not set" };
    try {
      const body = await this.#post(`${this.selfhostedUrl.replace(/\/+$/, "")}/chat/completions`, {
        model,
        messages: [
          { role: "system", content: system },
          { role: "user", content: prompt },
        ],
        max_tokens: MAX_REPLY_TOKENS,
        stream: false,
      });
      const reply = (body as { choices?: { message?: { content?: unknown } }[] } | null)?.choices?.[0]?.message?.content;
      return fromReply(reply, prompt, "selfhosted", model, "Self-hosted LLM");
    } catch (error) {
      logger.warn("Self-hosted LLM request failed:", error);
      return { text: prompt, status: "fallback", provider: "selfhosted", model, reason: "Self-hosted LLM request failed" };
    }
  }

  async #post(url: string, payload: unknown): Promise<unknown> {
    const response = await this.fetchImpl(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(llmTimeoutS(this.env) * 1000),
    });
    if (!response.ok) throw new Error(`HTTP ${response.status}`);
    return response.json();
  }

  /** The context length the model was trained on, from /api/show; undefined when unknown. */
  async #trainedContext(model: string): Promise<number | undefined> {
    try {
      const response = await this.fetchImpl(`${this.ollamaHost}/api/show`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ model }),
        signal: AbortSignal.timeout(SHOW_TIMEOUT_MS),
      });
      if (!response.ok) return undefined;
      const info = ((await response.json()) as { model_info?: unknown }).model_info;
      if (!info || typeof info !== "object") return undefined;
      for (const [key, value] of Object.entries(info)) {
        if (key.endsWith(".context_length") && Number.isInteger(value) && (value as number) > 0) return value as number;
      }
      return undefined;
    } catch {
      return undefined; // an older Ollama, a model not pulled yet: keep OLLAMA_NUM_CTX
    }
  }
}

/** An answered request: ok with its text, or invalid when the reply holds nothing. */
function fromReply(reply: unknown, prompt: string, provider: string, model: string, label: string): LLMResult {
  if (typeof reply === "string" && reply.trim()) return { text: reply, status: "ok", provider, model };
  logger.warn(`${label} returned an empty reply`);
  return { text: prompt, status: "invalid", provider, model, reason: `${label} returned an empty reply` };
}
