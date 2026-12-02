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


def ollama_num_ctx(env: Mapping[str, str] | None = None) -> int:
    """OLLAMA_NUM_CTX when it is a positive whole number, otherwise the default."""
    raw = _env_of(env).get("OLLAMA_NUM_CTX", "").strip()
    if not raw:
        return DEFAULT_OLLAMA_NUM_CTX
    if re.fullmatch(r"[0-9]+", raw) and int(raw) > 0:
        return int(raw)
    logger.warning(
        "Ignoring OLLAMA_NUM_CTX=%s: not a positive whole number",
        json.dumps(raw, ensure_ascii=False),
    )
    return DEFAULT_OLLAMA_NUM_CTX


# One local Ollama answers one request at a time and queues the rest, so parallel callers
# would spend their timeout waiting in its queue. Every call takes its turn here instead.
_TURN = threading.Lock()


def _field(value: Any, key: str) -> Any:
    """`value?.[key]` for a JSON object; None for anything else."""
    return value.get(key) if isinstance(value, dict) else None


class LLMClient:
    """Calls the configured self-hosted model. Building a client probes nothing."""

    def __init__(self, env: Mapping[str, str] | None = None) -> None:
        self._env = _env_of(env)
        self.provider = self._env.get("LLM_PROVIDER", "ollama").strip().lower() or "ollama"
        self.ollama_host = self._env.get("OLLAMA_HOST", "").strip() or LOCAL_OLLAMA
        self.ollama_num_ctx = ollama_num_ctx(self._env)
        self.selfhosted_url = self._env.get("LLM_BASE_URL", "").strip()
        self.selfhosted_model = self._env.get("LLM_MODEL", "").strip()
        self._ollama_model: str | None = None
        self._context_tokens: int | None = None
        self._local_models: list[str] | None = None
        self._lock = threading.Lock()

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
            response = requests.get(f"{LOCAL_OLLAMA}/api/tags", timeout=_LOCAL_PROBE_TIMEOUT_S)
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
        """OLLAMA_MODEL, else llama3:8b when the local Ollama has it (or is not asked), else its
        first chat model."""
        if self._ollama_model is None:
            self._ollama_model = self._pick_ollama_model()
        return self._ollama_model

    def _pick_ollama_model(self) -> str:
        named = self._env.get("OLLAMA_MODEL", "").strip()
        if named:
            return named
        if self._set("OLLAMA_HOST"):
            return DEFAULT_OLLAMA_MODEL
        local = self.local_ollama_models()
        if not local or DEFAULT_OLLAMA_MODEL in local:
            return DEFAULT_OLLAMA_MODEL
        # An embedding model cannot answer a chat request.
        return next((n for n in local if "embed" not in n.lower()), DEFAULT_OLLAMA_MODEL)

    def context_tokens(self) -> int | None:
        """The context Ollama really runs: OLLAMA_NUM_CTX capped at the model's trained context
        from /api/show. None for a self-hosted server, which does not say. Asked again until known.
        """
        if self.provider != "ollama":
            return None
        if self._context_tokens is not None:
            return self._context_tokens
        trained = self._trained_context(self.ollama_model())
        if trained is None:
            return self.ollama_num_ctx
        self._context_tokens = min(self.ollama_num_ctx, trained)
        return self._context_tokens

    def prompt_chars(self, cap: int) -> int:
        """The longest prompt, in characters, that leaves the model room to reply; at most cap."""
        if not self.configured():
            return cap
        tokens = self.context_tokens()
        if tokens is None:
            return cap
        reply = min(MAX_REPLY_TOKENS, tokens // 4)
        return max(min(cap, math.floor((tokens - reply) * _CHARS_PER_TOKEN)), 0)

    def complete(
        self,
        prompt: str,
        system: str,
        *,
        json: bool = False,
        on_start: Callable[[], None] | None = None,
    ) -> LLMResult:
        """Send one prompt. A failure returns the prompt as its text and a reason without
        exception text. `json` asks Ollama for a JSON body; the caller still parses it.
        `on_start` is called when this call's turn starts."""
        if not self.configured():
            return LLMResult(text=prompt, status="skipped", reason=NOT_CONFIGURED)
        if self.provider not in ("ollama", "selfhosted"):
            # No fall-through: a leftover setting must not send the prompt somewhere unexpected.
            logger.warning("Unsupported LLM_PROVIDER: %s", self.provider)
            return LLMResult(
                text=prompt, status="fallback",
                reason="unsupported LLM_PROVIDER, use ollama or selfhosted",
            )
        with _TURN:
            if on_start is not None:
                on_start()
            if self.provider == "ollama":
                return self._ollama(prompt, system, json)
            return self._selfhosted(prompt, system)

    def _ollama(self, prompt: str, system: str, as_json: bool) -> LLMResult:
        model = self.ollama_model()
        try:
            payload: dict[str, Any] = {
                "model": model,
                "messages": [
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
                "options": {"num_ctx": self.context_tokens()},
                "stream": False,
            }
            if as_json:
                payload["format"] = "json"
            body = self._post(f"{self.ollama_host}/api/chat", payload)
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
        response = requests.post(url, json=payload, timeout=llm_timeout_s(self._env))
        if not response.ok:
            raise RuntimeError(f"HTTP {response.status_code}")
        return response.json()

    def _trained_context(self, model: str) -> int | None:
        """The context length the model was trained on, from /api/show; None when unknown."""
        try:
            response = requests.post(
                f"{self.ollama_host}/api/show", json={"model": model}, timeout=_SHOW_TIMEOUT_S
            )
            if not response.ok:
                return None
            info = _field(response.json(), "model_info")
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
        except Exception:
            return None  # an older Ollama, a model not pulled yet: keep OLLAMA_NUM_CTX


def _from_reply(reply: Any, prompt: str, provider: str, model: str, label: str) -> LLMResult:
    """An answered request: ok with its text, or invalid when the reply holds nothing."""
    if isinstance(reply, str) and reply.strip():
        return LLMResult(text=reply, status="ok", provider=provider, model=model)
    logger.warning("%s returned an empty reply", label)
    return LLMResult(
        text=prompt, status="invalid", provider=provider, model=model,
        reason=f"{label} returned an empty reply",
    )
