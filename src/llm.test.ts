import { describe, expect, it, vi } from "vitest";
import { aggregateResults, LLMClient, resultLine, type LLMResult } from "./llm.js";

type Handler = (url: string, init?: RequestInit) => unknown;

/** A fake fetch: each handler returns a JSON body, a Response, or throws. */
function fakeFetch(routes: Record<string, Handler>) {
  const calls: { url: string; body?: unknown; signal?: AbortSignal | null }[] = [];
  const impl = vi.fn((input: string, init?: RequestInit) => {
    const url = input;
    calls.push({ url, body: typeof init?.body === "string" ? JSON.parse(init.body) : undefined, signal: init?.signal });
    const route = Object.keys(routes).find((path) => url.endsWith(path));
    if (!route) return Promise.reject(new Error(`connect ECONNREFUSED ${url}`));
    try {
      const out = routes[route]!(url, init);
      return Promise.resolve(out instanceof Response ? out : Response.json(out));
    } catch (error) {
      return Promise.reject(error instanceof Error ? error : new Error(String(error)));
    }
  });
  return { impl: impl as unknown as typeof fetch, calls };
}

const chat = (content: unknown) => ({ message: { content } });

describe("LLMClient configuration", () => {
  it("probes the local Ollama once and makes no call when nothing answers", async () => {
    const { impl, calls } = fakeFetch({});
    const client = new LLMClient({}, impl);
    const result = await client.complete("prompt", "system");
    expect(result).toMatchObject({ status: "skipped", text: "prompt" });
    await client.complete("again", "system");
    expect(calls.map((c) => c.url)).toEqual(["http://localhost:11434/api/tags"]);
    expect(calls[0]!.signal).toBeInstanceOf(AbortSignal);
  });

  it("prefers llama3:8b, else the first non-embedding model", async () => {
    const withLlama = fakeFetch({ "/api/tags": () => ({ models: [{ name: "nomic-embed-text" }, { name: "llama3:8b" }] }) });
    await expect(new LLMClient({}, withLlama.impl).ollamaModel()).resolves.toBe("llama3:8b");
    const without = fakeFetch({ "/api/tags": () => ({ models: [{ name: "nomic-embed-text" }, { name: "qwen2.5:7b" }] }) });
    await expect(new LLMClient({}, without.impl).ollamaModel()).resolves.toBe("qwen2.5:7b");
  });

  it("uses OLLAMA_HOST and OLLAMA_MODEL without probing localhost", async () => {
    const { impl, calls } = fakeFetch({ "/api/show": () => ({}), "/api/chat": () => chat("hi") });
    const client = new LLMClient({ OLLAMA_HOST: "http://gpu:11434", OLLAMA_MODEL: "mistral" }, impl);
    await expect(client.complete("p", "s")).resolves.toMatchObject({ status: "ok", text: "hi", model: "mistral" });
    expect(calls.map((c) => c.url)).toEqual(["http://gpu:11434/api/show", "http://gpu:11434/api/chat"]);
  });

  it("refuses an unknown LLM_PROVIDER without a call", async () => {
    const { impl, calls } = fakeFetch({});
    const result = await new LLMClient({ LLM_PROVIDER: "openai" }, impl).complete("p", "s");
    expect(result.status).toBe("fallback");
    expect(calls).toEqual([]);
  });
});

describe("LLMClient requests", () => {
  it("caps OLLAMA_NUM_CTX at the context /api/show reports and asks for JSON", async () => {
    const { impl, calls } = fakeFetch({
      "/api/show": () => ({ model_info: { "llama.context_length": 8192 } }),
      "/api/chat": () => chat('{"a":1}'),
    });
    const client = new LLMClient({ OLLAMA_HOST: "http://h", OLLAMA_NUM_CTX: "32768" }, impl);
    await client.complete("p", "s", { json: true });
    const body = calls.find((c) => c.url.endsWith("/api/chat"))!.body as { options: { num_ctx: number }; format?: string };
    expect(body.options.num_ctx).toBe(8192);
    expect(body.format).toBe("json");
    expect(await client.contextTokens()).toBe(8192);
  });

  it("defaults OLLAMA_NUM_CTX to 24576", async () => {
    const { impl } = fakeFetch({ "/api/show": () => ({ model_info: { "llama.context_length": 131072 } }) });
    await expect(new LLMClient({ OLLAMA_HOST: "http://h" }, impl).contextTokens()).resolves.toBe(24576);
  });

  it("posts to LLM_BASE_URL/chat/completions for a self-hosted server", async () => {
    const { impl, calls } = fakeFetch({ "/v1/chat/completions": () => ({ choices: [{ message: { content: "yo" } }] }) });
    const client = new LLMClient({ LLM_PROVIDER: "selfhosted", LLM_BASE_URL: "http://vllm:8000/v1/", LLM_MODEL: "m" }, impl);
    await expect(client.complete("p", "s")).resolves.toMatchObject({ status: "ok", text: "yo", provider: "selfhosted" });
    expect(calls[0]!.url).toBe("http://vllm:8000/v1/chat/completions");
  });

  it("keeps exception text out of the failure reason", async () => {
    const { impl } = fakeFetch({ "/api/show": () => ({}), "/api/chat": () => { throw new Error("secret token xyz leaked"); } });
    const result = await new LLMClient({ OLLAMA_HOST: "http://h" }, impl).complete("p", "s");
    expect(result).toMatchObject({ status: "fallback", reason: "Ollama request failed", text: "p" });
    expect(JSON.stringify(result)).not.toContain("secret");
  });

  it("marks an empty reply invalid", async () => {
    const { impl } = fakeFetch({ "/api/show": () => ({}), "/api/chat": () => chat("  ") });
    await expect(new LLMClient({ OLLAMA_HOST: "http://h" }, impl).complete("p", "s")).resolves.toMatchObject({ status: "invalid" });
  });

  it("bounds each request by LLM_TIMEOUT_S", async () => {
    const timeout = vi.spyOn(AbortSignal, "timeout");
    const { impl } = fakeFetch({ "/api/show": () => ({}), "/api/chat": () => chat("ok") });
    await new LLMClient({ OLLAMA_HOST: "http://h", LLM_TIMEOUT_S: "42" }, impl).complete("p", "s");
    expect(timeout).toHaveBeenCalledWith(42_000);
    timeout.mockRestore();
  });

  it("makes calls take turns", async () => {
    let inFlight = 0;
    let peak = 0;
    const impl = vi.fn(async (input: string) => {
      if (input.endsWith("/api/show")) return Response.json({});
      inFlight++;
      peak = Math.max(peak, inFlight);
      await new Promise((resolve) => setTimeout(resolve, 5));
      inFlight--;
      return Response.json(chat("ok"));
    }) as unknown as typeof fetch;
    const client = new LLMClient({ OLLAMA_HOST: "http://h" }, impl);
    const started: number[] = [];
    await Promise.all([1, 2, 3].map((n) => client.complete(`p${n}`, "s", { onStart: () => started.push(n) })));
    expect(peak).toBe(1);
    expect(started).toEqual([1, 2, 3]);
  });
});

describe("results", () => {
  const ok: LLMResult = { text: "a", status: "ok", provider: "ollama", model: "llama3:8b" };
  const failed: LLMResult = { text: "p", status: "fallback", provider: "ollama", model: "llama3:8b", reason: "Ollama request failed" };

  it("aggregates to one run-level line", () => {
    expect(resultLine(aggregateResults([ok, ok]))).toBe("LLM: ollama/llama3:8b responded");
    expect(resultLine(aggregateResults([ok, failed]))).toBe("LLM: fallback (Ollama request failed)");
    expect(aggregateResults([ok, failed], true)).toMatchObject({ status: "partial", reason: "1 of 2 calls answered; Ollama request failed" });
    expect(aggregateResults([]).status).toBe("skipped");
  });
});
