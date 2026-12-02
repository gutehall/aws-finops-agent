"""LLM client for self-hosted models only: Ollama or an OpenAI-compatible server.

There is no cloud provider and no API key, by design. Same contract as aws-arch-agent.
"""

from __future__ import annotations

import json
import logging
import math
import os
import re
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, Protocol

import requests
from requests.adapters import HTTPAdapter

from aws_finops_agent.models import LLMStatus

logger = logging.getLogger(__name__)

# A stalled model must not hang a scan; a local model answering a full batch can take minutes.
DEFAULT_LLM_TIMEOUT_S = 300
# Room for a full batch of verdicts, so the reply is not cut off into invalid JSON.
MAX_REPLY_TOKENS = 4096
# Ollama silently cuts a prompt longer than its context; its own default is far too small.
DEFAULT_OLLAMA_NUM_CTX = 24576
# Characters per token when sizing a prompt (llama3 measured about 4; 3.5 leaves room).
_CHARS_PER_TOKEN = 3.5
# One num_ctx per review, from the largest prompt: Ollama reallocates its KV cache when it changes.
NUM_CTX_BUCKETS = (8192, 16384, 24576, 32768)
# A model at or below this context shrinks verdict batches; the CLI says so.
SHORT_CONTEXT_TOKENS = 8192
# Auto-selection prefers a model trained on at least this much context.
SUFFICIENT_CONTEXT_TOKENS = 16384
# Auto-selection order among pulled chat models; names in one tuple rank the same.
PREFERRED_FAMILIES: tuple[tuple[str, ...], ...] = (
    ("qwen2.5-coder",),
    ("qwen3",),
    ("qwen2.5",),
    ("llama3.3", "llama3.1"),
    ("gemma3",),
    ("mistral-nemo",),
)
DEFAULT_OLLAMA_KEEP_ALIVE = "10m"
_SHOW_TIMEOUT_S = 10.0
_LOCAL_PROBE_TIMEOUT_S = 1.0

LOCAL_OLLAMA = "http://localhost:11434"
DEFAULT_OLLAMA_MODEL = "llama3:8b"
# Any of these means the user chose a model server; otherwise a local Ollama is probed.
CONFIG_VARS = ("OLLAMA_HOST", "OLLAMA_MODEL", "LLM_BASE_URL", "LLM_MODEL", "LLM_PROVIDER")
NOT_CONFIGURED = (
    "no LLM configured: set OLLAMA_HOST or LLM_BASE_URL, or run Ollama on localhost:11434"
)


@dataclass(frozen=True)
class LLMResult:
    """What one LLM call, or one whole run, did. A failed call keeps the prompt as its text."""

    text: str
    status: LLMStatus
    provider: str | None = None
    model: str | None = None
    # Never includes exception text.
    reason: str | None = None


NO_LLM = LLMResult(text="", status="skipped", reason="--no-llm")
NO_CALL = LLMResult(text="", status="skipped", reason="no LLM call made")


class LLMResultLike(Protocol):
    """The run-level model result the report needs: status and who answered."""

    @property
    def status(self) -> Any: ...
    @property
    def provider(self) -> str | None: ...
    @property
    def model(self) -> str | None: ...
    @property
    def reason(self) -> str | None: ...


def _js(value: str | None) -> str:
    """A possibly missing string as a JavaScript template literal prints it."""
    return "undefined" if value is None else value


def result_line(result: LLMResultLike) -> str:
    """The one status line the terminal summary and the report print."""
    if result.status == "ok":
        return f"LLM: {_js(result.provider)}/{_js(result.model)} responded"
    return f"LLM: {result.status} ({_js(result.reason)})"


def aggregate_results(results: Sequence[LLMResult], allow_partial: bool = False) -> LLMResult:
    """One run-level result with no text: the first non-ok call, otherwise the first ok call.

    With allow_partial, some ok and some failed calls are `partial`. No calls at all is NO_CALL.
    """
    if not results:
        return NO_CALL
    ok = [r for r in results if r.status == "ok"]
    failed = [r for r in results if r.status != "ok"]
    if allow_partial and ok and failed:
        return LLMResult(
            text="",
            status="partial",
            provider=ok[0].provider,
            model=ok[0].model,
            reason=f"{len(ok)} of {len(results)} calls answered; {_js(failed[0].reason)}",
        )
    return replace(failed[0] if failed else results[0], text="")


_JS_DECIMAL = re.compile(r"[+-]?(?:Infinity|(?:[0-9]+\.?[0-9]*|\.[0-9]+)(?:[eE][+-]?[0-9]+)?)")
_JS_RADIX = {"x": (16, "0-9a-fA-F"), "o": (8, "0-7"), "b": (2, "01")}


def _js_number(text: str) -> float:
    """Number(text) for a trimmed, non-empty string; NaN when it is not a number."""
    if _JS_DECIMAL.fullmatch(text):
        return float(text.replace("Infinity", "inf"))
    if len(text) > 2 and text[0] == "0" and text[1].lower() in _JS_RADIX:
        base, digits = _JS_RADIX[text[1].lower()]
        if re.fullmatch(f"[{digits}]+", text[2:]):
            return float(int(text[2:], base))
    return math.nan


def _env_of(env: Mapping[str, str] | None) -> Mapping[str, str]:
    return os.environ if env is None else env


def llm_timeout_s(env: Mapping[str, str] | None = None) -> float:
    """LLM_TIMEOUT_S when it is a positive number of seconds, otherwise the default."""
    raw = _env_of(env).get("LLM_TIMEOUT_S", "").strip()
    if not raw:
        return DEFAULT_LLM_TIMEOUT_S
    value = _js_number(raw)
    if math.isfinite(value) and value > 0:
        return value
    logger.warning(
        "Ignoring LLM_TIMEOUT_S=%s: not a positive number of seconds",
        json.dumps(raw, ensure_ascii=False),
    )
    return DEFAULT_LLM_TIMEOUT_S


def _positive_int(env: Mapping[str, str] | None, name: str) -> int | None:
    """The variable when it is a positive whole number; None when unset or invalid (warned)."""
    raw = _env_of(env).get(name, "").strip()
    if not raw:
        return None
    if re.fullmatch(r"[0-9]+", raw) and int(raw) > 0:
        return int(raw)
    logger.warning(
        "Ignoring %s=%s: not a positive whole number", name, json.dumps(raw, ensure_ascii=False)
    )
    return None


def ollama_num_ctx(env: Mapping[str, str] | None = None) -> int:
    """OLLAMA_NUM_CTX when it is a positive whole number, otherwise the default."""
    return _positive_int(env, "OLLAMA_NUM_CTX") or DEFAULT_OLLAMA_NUM_CTX


def ollama_concurrency(env: Mapping[str, str] | None = None) -> int:
    """OLLAMA_CONCURRENCY: how many model calls may run at once. Match the server's
    OLLAMA_NUM_PARALLEL; extra calls would only wait in its queue. Default 1."""
    return _positive_int(env, "OLLAMA_CONCURRENCY") or 1


def ollama_temperature(env: Mapping[str, str] | None = None) -> float:
    """OLLAMA_TEMPERATURE when it is a number from 0 to 2, otherwise 0 (deterministic)."""
    raw = _env_of(env).get("OLLAMA_TEMPERATURE", "").strip()
    if not raw:
        return 0.0
    value = _js_number(raw)
    if math.isfinite(value) and 0 <= value <= 2:
        return value
    logger.warning(
        "Ignoring OLLAMA_TEMPERATURE=%s: not a number from 0 to 2",
        json.dumps(raw, ensure_ascii=False),
    )
    return 0.0


def _truthy(env: Mapping[str, str], name: str) -> bool:
    return env.get(name, "").strip().lower() in ("1", "true", "yes", "on")


@dataclass(frozen=True)
class ModelInfo:
    """What /api/show says about a model; empty fields when it does not say."""

    context_length: int | None
    capabilities: frozenset[str]


# /api/show answers by (Ollama host, model), shared by every client in the process. A failed
# lookup is not stored, so it is asked again.
_SHOW_CACHE: dict[tuple[str, str], ModelInfo] = {}
_SHOW_LOCK = threading.Lock()
# Hosts that answered HTTP 400 to a JSON Schema `format`: an older Ollama. They get "json".
_SCHEMA_REJECTED: set[str] = set()


class _HttpError(RuntimeError):
    def __init__(self, status: int) -> None:
        super().__init__(f"HTTP {status}")
        self.status = status


def _context_length(info: Any) -> int | None:
    if not isinstance(info, dict):
        return None
    for key, value in info.items():
        if (
            key.endswith(".context_length")
            and isinstance(value, (int, float))
            and not isinstance(value, bool)
            and float(value).is_integer()
            and value > 0
        ):
            return int(value)
    return None


_EMBEDDING_NAME = re.compile(r"embed|minilm|rerank|(?:^|/)bge[-:]")


def is_embedding_name(name: str) -> bool:
    """An embedding or reranking model by its name; it cannot answer a chat request."""
    return bool(_EMBEDDING_NAME.search(name.lower()))


def family_rank(name: str) -> int:
    """The model's place in PREFERRED_FAMILIES; len(PREFERRED_FAMILIES) when not listed."""
    base = name.lower().split(":", 1)[0].rsplit("/", 1)[-1]
    for rank, families in enumerate(PREFERRED_FAMILIES):
        if any(base == f or base.startswith(f"{f}-") for f in families):
            return rank
    return len(PREFERRED_FAMILIES)


def _field(value: Any, key: str) -> Any:
    """`value?.[key]` for a JSON object; None for anything else."""
    return value.get(key) if isinstance(value, dict) else None


class LLMClient:
    """Calls the configured self-hosted model. Building a client probes nothing."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = _env_of(env)
        self.provider = self._env.get("LLM_PROVIDER", "ollama").strip().lower() or "ollama"
        self.ollama_host = self._env.get("OLLAMA_HOST", "").strip() or LOCAL_OLLAMA
        # Set explicitly, OLLAMA_NUM_CTX is used as is (capped at the trained context).
        self.explicit_num_ctx = _positive_int(self._env, "OLLAMA_NUM_CTX")
        self.ollama_num_ctx = self.explicit_num_ctx or DEFAULT_OLLAMA_NUM_CTX
        self.selfhosted_url = self._env.get("LLM_BASE_URL", "").strip()
        self.selfhosted_model = self._env.get("LLM_MODEL", "").strip()
        self.concurrency = ollama_concurrency(self._env)
        self.temperature = ollama_temperature(self._env)
        self.think = _truthy(self._env, "OLLAMA_THINK")
        self.keep_alive = (
            self._env.get("OLLAMA_KEEP_ALIVE", "").strip() or DEFAULT_OLLAMA_KEEP_ALIVE
        )
        self._ollama_model: str | None = None
        self._review_ctx: int | None = None
        self._local_models: list[str] | None = None
        self._lock = threading.Lock()
        # Calls beyond what the server runs in parallel would spend their timeout in its queue.
        self._turn = threading.Semaphore(self.concurrency)
        # Building a session opens no connection; it keeps them open for reuse.
        self._http = requests.Session()
        adapter = HTTPAdapter(pool_maxsize=self.concurrency)
        self._http.mount("http://", adapter)
        self._http.mount("https://", adapter)

    def _set(self, name: str) -> bool:
        return bool(self._env.get(name, "").strip())

    def local_ollama_models(self) -> list[str]:
        """The models a local Ollama has pulled; empty when none answers. Asked once per client."""
        with self._lock:
            if self._local_models is None:
                self._local_models = self._probe_local()
            return self._local_models

    def _probe_local(self) -> list[str]:
        try:
            response = self._http.get(f"{LOCAL_OLLAMA}/api/tags", timeout=_LOCAL_PROBE_TIMEOUT_S)
            if not response.ok:
                return []
            models = _field(response.json(), "models")
            if not isinstance(models, list):
                return []
            names = [_field(m, "name") for m in models]
            return [n for n in names if isinstance(n, str) and n]
        except Exception:
            return []  # not running, refused, not Ollama: no LLM

    def configured(self) -> bool:
        """True when the environment names a model server, or a local Ollama answers with a model."""
        if any(self._set(name) for name in CONFIG_VARS):
            return True
        return len(self.local_ollama_models()) > 0

    def ollama_model(self) -> str:
        """OLLAMA_MODEL, else the best chat model the local Ollama has pulled, else llama3:8b."""
        if self._ollama_model is None:
            self._ollama_model = self._pick_ollama_model()
        return self._ollama_model

    def _pick_ollama_model(self) -> str:
        named = self._env.get("OLLAMA_MODEL", "").strip()
        if named:
            return named
        if self._set("OLLAMA_HOST"):
            return DEFAULT_OLLAMA_MODEL
        ranked = rank_models(self.local_ollama_models(), self.model_info)
        return ranked[0] if ranked else DEFAULT_OLLAMA_MODEL

    def model_info(self, model: str) -> ModelInfo | None:
        """/api/show for a model on this client's Ollama, cached per process; None when the
        lookup failed (an older Ollama, a model not pulled yet), which is asked again."""
        key = (self.ollama_host, model)
        with _SHOW_LOCK:
            cached = _SHOW_CACHE.get(key)
        if cached is not None:
            return cached
        try:
            response = self._http.post(
                f"{self.ollama_host}/api/show", json={"model": model}, timeout=_SHOW_TIMEOUT_S
            )
            if not response.ok:
                return None
            body = response.json()
        except Exception:
            return None
        if not isinstance(body, dict):
            return None
        raw_caps = body.get("capabilities")
        caps = (
            frozenset(c for c in raw_caps if isinstance(c, str))
            if isinstance(raw_caps, list) else frozenset()
        )
        info = ModelInfo(_context_length(body.get("model_info")), caps)
        with _SHOW_LOCK:
            return _SHOW_CACHE.setdefault(key, info)

    def _trained_context(self) -> int | None:
        info = self.model_info(self.ollama_model())
        return info.context_length if info is not None else None

    def _sizing_tokens(self) -> int:
        """OLLAMA_NUM_CTX (or its default) capped at the model's trained context."""
        trained = self._trained_context()
        return self.ollama_num_ctx if trained is None else min(self.ollama_num_ctx, trained)

    def capacity_tokens(self) -> int | None:
        """The most context a review may use: OLLAMA_NUM_CTX (or its default) capped at the
        model's trained context. None for a self-hosted server, which does not say, or when no
        model server is configured."""
        if self.provider != "ollama" or not self.configured():
            return None
        return self._sizing_tokens()

    def context_tokens(self) -> int | None:
        """The context Ollama runs: the review's num_ctx once plan_context set it, else
        capacity_tokens()."""
        if self._review_ctx is not None and self.provider == "ollama":
            return self._review_ctx
        return self.capacity_tokens()

    def plan_context(self, largest_prompt_chars: int) -> int | None:
        """Fix num_ctx for the rest of the review: the smallest of NUM_CTX_BUCKETS that holds the
        largest prompt plus a full reply, capped at the trained context. An explicit
        OLLAMA_NUM_CTX is kept as is. Returns the num_ctx the calls will send."""
        if self.provider != "ollama" or not self.configured():
            return None
        if self.explicit_num_ctx is not None:
            self._review_ctx = self._sizing_tokens()
            return self._review_ctx
        need = math.ceil(largest_prompt_chars / _CHARS_PER_TOKEN) + MAX_REPLY_TOKENS
        bucket = next((b for b in NUM_CTX_BUCKETS if b >= need), NUM_CTX_BUCKETS[-1])
        trained = self._trained_context()
        self._review_ctx = bucket if trained is None else min(bucket, trained)
        return self._review_ctx

    def prompt_chars(self, cap: int) -> int:
        """The longest prompt, in characters, that leaves the model room to reply; at most cap."""
        if self.provider != "ollama" or not self.configured():
            return cap
        # Sized from what the model can hold, not from a num_ctx a previous review planned.
        tokens = self._sizing_tokens()
        reply = _reply_tokens(tokens)
        return max(min(cap, math.floor((tokens - reply) * _CHARS_PER_TOKEN)), 0)

    def complete(
        self,
        prompt: str,
        system: str,
        *,
        json: bool | Mapping[str, Any] = False,
        on_start: Callable[[], None] | None = None,
    ) -> LLMResult:
        """Send one prompt. A failure returns the prompt as its text and a reason without
        exception text. `json` asks Ollama for a JSON body: True for any JSON, a JSON Schema
        for that shape. The caller still parses it. `on_start` is called when this call's turn
        starts; at most OLLAMA_CONCURRENCY calls run at once."""
        if not self.configured():
            return LLMResult(text=prompt, status="skipped", reason=NOT_CONFIGURED)
        if self.provider not in ("ollama", "selfhosted"):
            # No fall-through: a leftover setting must not send the prompt somewhere unexpected.
            logger.warning("Unsupported LLM_PROVIDER: %s", self.provider)
            return LLMResult(
                text=prompt, status="fallback",
                reason="unsupported LLM_PROVIDER, use ollama or selfhosted",
            )
        with self._turn:
            if on_start is not None:
                on_start()
            if self.provider == "ollama":
                return self._ollama(prompt, system, json)
            return self._selfhosted(prompt, system)

    def _ollama(self, prompt: str, system: str, as_json: bool | Mapping[str, Any]) -> LLMResult:
        model = self.ollama_model()
        try:
            num_ctx = self.context_tokens()
            payload: dict[str, Any] = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "options": {
                    "num_ctx": num_ctx,
                    "temperature": self.temperature,
                    # The same reply room prompt_chars leaves, so a full prompt still fits.
                    "num_predict": _reply_tokens(num_ctx),
                },
                "stream": False,
                "keep_alive": self.keep_alive,
            }
            info = self.model_info(model)
            if info is not None and "thinking" in info.capabilities:
                # Reasoning tokens slow a verdict down and add nothing to it.
                payload["think"] = self.think
            schema = (
                dict(as_json)
                if isinstance(as_json, Mapping) and self.ollama_host not in _SCHEMA_REJECTED
                else None
            )
            if as_json:
                payload["format"] = schema if schema is not None else "json"
            url = f"{self.ollama_host}/api/chat"
            try:
                body = self._post(url, payload)
            except _HttpError as error:
                if schema is None or error.status != 400:
                    raise
                # An older Ollama takes only "json"; remember that for this host.
                _SCHEMA_REJECTED.add(self.ollama_host)
                body = self._post(url, {**payload, "format": "json"})
            _log_timing(model, body)
            reply = _field(_field(body, "message"), "content")
            return _from_reply(reply, prompt, "ollama", model, "Ollama")
        except Exception as error:
            logger.warning("Ollama request failed:", exc_info=error)
            return LLMResult(
                text=prompt, status="fallback", provider="ollama", model=model,
                reason="Ollama request failed",
            )

    def _selfhosted(self, prompt: str, system: str) -> LLMResult:
        """vLLM, llama.cpp, LM Studio, LocalAI: anything serving /chat/completions."""
        model = self.selfhosted_model
        if not self.selfhosted_url:
            return LLMResult(
                text=prompt, status="fallback", provider="selfhosted", model=model,
                reason="LLM_BASE_URL not set",
            )
        if not model:
            return LLMResult(
                text=prompt, status="fallback", provider="selfhosted", reason="LLM_MODEL not set"
            )
        try:
            body = self._post(
                f"{self.selfhosted_url.rstrip('/')}/chat/completions",
                {
                    "model": model,
                    "messages": [
                        {"role": "system", "content": system},
                        {"role": "user", "content": prompt},
                    ],
                    "max_tokens": MAX_REPLY_TOKENS,
                    "temperature": 0,
                    "stream": False,
                },
            )
            choices = _field(body, "choices")
            first = choices[0] if isinstance(choices, list) and choices else None
            reply = _field(_field(first, "message"), "content")
            return _from_reply(reply, prompt, "selfhosted", model, "Self-hosted LLM")
        except Exception as error:
            logger.warning("Self-hosted LLM request failed:", exc_info=error)
            return LLMResult(
                text=prompt, status="fallback", provider="selfhosted", model=model,
                reason="Self-hosted LLM request failed",
            )

    def _post(self, url: str, payload: Any) -> Any:
        response = self._http.post(url, json=payload, timeout=llm_timeout_s(self._env))
        if not response.ok:
            raise _HttpError(response.status_code)
        return response.json()


def _reply_tokens(num_ctx: int | None) -> int:
    """Tokens kept for the reply: MAX_REPLY_TOKENS, or a quarter of a short context."""
    return MAX_REPLY_TOKENS if num_ctx is None else min(MAX_REPLY_TOKENS, num_ctx // 4)


def rank_models(names: Sequence[str], info: Callable[[str], ModelInfo | None]) -> list[str]:
    """Pulled models that can chat, best first: trained on enough context, then by
    PREFERRED_FAMILIES, then in the order Ollama listed them."""

    def chat_capable(name: str) -> bool:
        if is_embedding_name(name):
            return False
        details = info(name)
        # An older Ollama reports no capabilities; then the name has to do.
        return details is None or not details.capabilities or "completion" in details.capabilities

    def key(item: tuple[int, str]) -> tuple[int, int, int]:
        index, name = item
        details = info(name)
        context = details.context_length if details is not None else None
        short = 0 if context is not None and context >= SUFFICIENT_CONTEXT_TOKENS else 1
        return short, family_rank(name), index

    candidates = [(i, n) for i, n in enumerate(names) if chat_capable(n)]
    return [n for _, n in sorted(candidates, key=key)]


def _log_timing(model: str, body: Any) -> None:
    """Ollama's own token counts and time for one call; LOG_LEVEL=info shows them."""
    total = _field(body, "total_duration")
    millis = (
        int(total // 1_000_000)
        if isinstance(total, (int, float)) and not isinstance(total, bool) else None
    )
    logger.info(
        "Ollama %s: prompt_eval_count=%s eval_count=%s total_duration=%sms",
        model, _field(body, "prompt_eval_count"), _field(body, "eval_count"), millis,
    )


def _from_reply(reply: Any, prompt: str, provider: str, model: str, label: str) -> LLMResult:
    """An answered request: ok with its text, or invalid when the reply holds nothing."""
    if isinstance(reply, str) and reply.strip():
        return LLMResult(text=reply, status="ok", provider=provider, model=model)
    logger.warning("%s returned an empty reply", label)
    return LLMResult(
        text=prompt, status="invalid", provider=provider, model=model,
        reason=f"{label} returned an empty reply",
    )
