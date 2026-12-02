"""The self-hosted LLM client against a fake `requests`: no network."""

import threading
import time

import pytest

from aws_finops_agent import llm as llm_module
from aws_finops_agent.llm import LLMClient, LLMResult, aggregate_results, result_line


class FakeResponse:
    def __init__(self, body=None, status=200):
        self._body = body
        self.status_code = status
        self.ok = 200 <= status < 300

    def json(self):
        if isinstance(self._body, Exception):
            raise self._body
        return self._body


class FakeHttp:
    """Routes by URL suffix. A handler returns a JSON body or a FakeResponse, or raises."""

    def __init__(self, routes=None):
        self.routes = routes or {}
        self.calls = []

    def _call(self, method, url, json=None, timeout=None, **_):
        self.calls.append({"method": method, "url": url, "body": json, "timeout": timeout})
        route = next((path for path in self.routes if url.endswith(path)), None)
        if route is None:
            raise ConnectionError(f"connect ECONNREFUSED {url}")
        out = self.routes[route](url, json)
        return out if isinstance(out, FakeResponse) else FakeResponse(out)

    def get(self, url, **kwargs):
        return self._call("GET", url, **kwargs)

    def post(self, url, **kwargs):
        return self._call("POST", url, **kwargs)

    @property
    def urls(self):
        return [c["url"] for c in self.calls]


@pytest.fixture
def http(monkeypatch):
    def install(routes=None):
        fake = FakeHttp(routes)
        monkeypatch.setattr(llm_module.requests, "get", fake.get)
        monkeypatch.setattr(llm_module.requests, "post", fake.post)
        return fake

    return install


def chat(content):
    return lambda url, body: {"message": {"content": content}}


def empty(url, body):
    return {}


class TestConfiguration:
    def test_probes_the_local_ollama_once_with_a_1s_timeout_and_makes_no_call_when_nothing_answers(
        self, http
    ):
        fake = http()
        client = LLMClient({})
        result = client.complete("prompt", "system")
        assert (result.status, result.text) == ("skipped", "prompt")
        client.complete("again", "system")
        assert fake.urls == ["http://localhost:11434/api/tags"]
        assert fake.calls[0]["method"] == "GET"
        assert fake.calls[0]["timeout"] == 1

    def test_prefers_llama3_8b_else_the_first_non_embedding_model(self, http):
        http({"/api/tags": lambda u, b: {
            "models": [{"name": "nomic-embed-text"}, {"name": "llama3:8b"}]}})
        assert LLMClient({}).ollama_model() == "llama3:8b"
        http({"/api/tags": lambda u, b: {
            "models": [{"name": "nomic-embed-text"}, {"name": "qwen2.5:7b"}]}})
        assert LLMClient({}).ollama_model() == "qwen2.5:7b"

    def test_a_local_ollama_with_a_model_is_used_without_configuration(self, http):
        fake = http({
            "/api/tags": lambda u, b: {"models": [{"name": "llama3:8b"}]},
            "/api/show": empty,
            "/api/chat": chat("hi"),
        })
        result = LLMClient({}).complete("p", "s")
        assert (result.status, result.provider, result.model) == ("ok", "ollama", "llama3:8b")
        assert fake.urls == [
            "http://localhost:11434/api/tags",
            "http://localhost:11434/api/show",
            "http://localhost:11434/api/chat",
        ]

    def test_uses_ollama_host_and_ollama_model_without_probing_localhost(self, http):
        fake = http({"/api/show": empty, "/api/chat": chat("hi")})
        client = LLMClient({"OLLAMA_HOST": "http://gpu:11434", "OLLAMA_MODEL": "mistral"})
        result = client.complete("p", "s")
        assert (result.status, result.text, result.model) == ("ok", "hi", "mistral")
        assert fake.urls == ["http://gpu:11434/api/show", "http://gpu:11434/api/chat"]

    @pytest.mark.parametrize("provider", ["openai", "bedrock", "anthropic"])
    def test_refuses_an_unknown_llm_provider_without_a_call(self, http, provider):
        fake = http()
        result = LLMClient({"LLM_PROVIDER": provider}).complete("p", "s")
        assert result.status == "fallback"
        assert fake.calls == []

    def test_defaults(self, monkeypatch):
        for name in ("LLM_PROVIDER", "OLLAMA_HOST", "LLM_BASE_URL", "LLM_MODEL", "OLLAMA_NUM_CTX"):
            monkeypatch.delenv(name, raising=False)
        client = LLMClient()
        assert (client.provider, client.ollama_host, client.ollama_num_ctx) == (
            "ollama", "http://localhost:11434", 24576
        )
        assert (client.selfhosted_url, client.selfhosted_model) == ("", "")
        assert llm_module.llm_timeout_s({}) == 300
        assert llm_module.llm_timeout_s({"LLM_TIMEOUT_S": "abc"}) == 300
        assert llm_module.llm_timeout_s({"LLM_TIMEOUT_S": "-1"}) == 300
        assert llm_module.ollama_num_ctx({"OLLAMA_NUM_CTX": "1.5"}) == 24576
        assert llm_module.ollama_num_ctx({"OLLAMA_NUM_CTX": "0"}) == 24576


class TestRequests:
    def test_caps_ollama_num_ctx_at_the_context_api_show_reports_and_asks_for_json(self, http):
        fake = http({
            "/api/show": lambda u, b: {"model_info": {"llama.context_length": 8192}},
            "/api/chat": chat('{"a":1}'),
        })
        client = LLMClient({"OLLAMA_HOST": "http://h", "OLLAMA_NUM_CTX": "32768"})
        client.complete("p", "s", json=True)
        body = next(c["body"] for c in fake.calls if c["url"].endswith("/api/chat"))
        assert body["options"]["num_ctx"] == 8192
        assert body["format"] == "json"
        assert body["stream"] is False
        assert client.context_tokens() == 8192

    def test_defaults_ollama_num_ctx_to_24576(self, http):
        http({"/api/show": lambda u, b: {"model_info": {"llama.context_length": 131072}}})
        assert LLMClient({"OLLAMA_HOST": "http://h"}).context_tokens() == 24576

    def test_posts_to_llm_base_url_chat_completions_for_a_self_hosted_server(self, http):
        fake = http({"/v1/chat/completions": lambda u, b: {"choices": [{"message": {"content": "yo"}}]}})
        client = LLMClient(
            {"LLM_PROVIDER": "selfhosted", "LLM_BASE_URL": "http://vllm:8000/v1/", "LLM_MODEL": "m"}
        )
        result = client.complete("p", "s")
        assert (result.status, result.text, result.provider) == ("ok", "yo", "selfhosted")
        assert fake.calls[0]["url"] == "http://vllm:8000/v1/chat/completions"
        assert fake.calls[0]["body"]["max_tokens"] == 4096

    def test_self_hosted_needs_a_url_and_a_model(self, http):
        fake = http()
        assert LLMClient({"LLM_PROVIDER": "selfhosted", "LLM_MODEL": "m"}).complete(
            "p", "s").reason == "LLM_BASE_URL not set"
        assert LLMClient({"LLM_PROVIDER": "selfhosted", "LLM_BASE_URL": "http://x"}).complete(
            "p", "s").reason == "LLM_MODEL not set"
        assert fake.calls == []

    def test_keeps_exception_text_out_of_the_failure_reason(self, http):
        def boom(url, body):
            raise RuntimeError("secret token xyz leaked")

        http({"/api/show": empty, "/api/chat": boom})
        result = LLMClient({"OLLAMA_HOST": "http://h"}).complete("p", "s")
        assert (result.status, result.reason, result.text) == (
            "fallback", "Ollama request failed", "p"
        )
        assert "secret" not in repr(result)

    def test_an_http_error_is_a_fallback(self, http):
        http({"/api/show": empty, "/api/chat": lambda u, b: FakeResponse({}, 500)})
        assert LLMClient({"OLLAMA_HOST": "http://h"}).complete("p", "s").status == "fallback"

    def test_marks_an_empty_reply_invalid(self, http):
        http({"/api/show": empty, "/api/chat": chat("  ")})
        assert LLMClient({"OLLAMA_HOST": "http://h"}).complete("p", "s").status == "invalid"

    def test_bounds_each_request_by_llm_timeout_s(self, http):
        fake = http({"/api/show": empty, "/api/chat": chat("ok")})
        LLMClient({"OLLAMA_HOST": "http://h", "LLM_TIMEOUT_S": "42"}).complete("p", "s")
        chat_call = next(c for c in fake.calls if c["url"].endswith("/api/chat"))
        assert chat_call["timeout"] == 42

    def test_makes_calls_take_turns(self, http):
        in_flight = 0
        peak = 0
        guard = threading.Lock()

        def slow(url, body):
            nonlocal in_flight, peak
            with guard:
                in_flight += 1
                peak = max(peak, in_flight)
            time.sleep(0.02)
            with guard:
                in_flight -= 1
            return {"message": {"content": "ok"}}

        http({"/api/show": empty, "/api/chat": slow})
        client = LLMClient({"OLLAMA_HOST": "http://h"})
        started = []
        threads = [
            threading.Thread(
                target=client.complete, args=(f"p{n}", "s"),
                kwargs={"on_start": lambda n=n: started.append(n)},
            )
            for n in (1, 2, 3)
        ]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert peak == 1
        assert sorted(started) == [1, 2, 3]


class TestResults:
    ok = LLMResult(text="a", status="ok", provider="ollama", model="llama3:8b")
    failed = LLMResult(
        text="p", status="fallback", provider="ollama", model="llama3:8b",
        reason="Ollama request failed",
    )

    def test_aggregates_to_one_run_level_line(self):
        assert result_line(aggregate_results([self.ok, self.ok])) == "LLM: ollama/llama3:8b responded"
        assert result_line(aggregate_results([self.ok, self.failed])) == (
            "LLM: fallback (Ollama request failed)"
        )
        partial = aggregate_results([self.ok, self.failed], True)
        assert (partial.status, partial.reason) == (
            "partial", "1 of 2 calls answered; Ollama request failed"
        )
        assert aggregate_results([]).status == "skipped"
        assert aggregate_results([self.ok]).text == ""
