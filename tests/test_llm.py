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

    def mount(self, prefix, adapter):
        self.mounted = getattr(self, "mounted", []) + [(prefix, adapter)]

    @property
    def urls(self):
        return [c["url"] for c in self.calls]


@pytest.fixture
def http(monkeypatch):
    def install(routes=None):
        fake = FakeHttp(routes)
        # Every client shares this fake as its pooled session.
        monkeypatch.setattr(llm_module.requests, "Session", lambda: fake)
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

    def test_skips_embedding_models_and_falls_back_to_the_first_chat_model(self, http):
        http({"/api/tags": lambda u, b: {
            "models": [{"name": "nomic-embed-text"}, {"name": "llama3:8b"}]}})
        assert LLMClient({}).ollama_model() == "llama3:8b"
        http({"/api/tags": lambda u, b: {
            "models": [{"name": "nomic-embed-text"}, {"name": "bge-m3:latest"}]}})
        assert LLMClient({}).ollama_model() == "llama3:8b"  # nothing can chat: the default

    def test_ranks_long_context_preferred_families_over_llama3_8b(self, http):
        shows = {
            "llama3:8b": {"model_info": {"llama.context_length": 8192},
                          "capabilities": ["completion"]},
            "gemma3:12b": {"model_info": {"gemma3.context_length": 131072},
                           "capabilities": ["completion", "vision"]},
            "qwen2.5-coder:14b": {"model_info": {"qwen2.context_length": 32768},
                                  "capabilities": ["completion", "tools"]},
            "tiny-vectors:1b": {"model_info": {"bert.context_length": 131072},
                               "capabilities": ["embedding"]},
        }
        fake = http({
            "/api/tags": lambda u, b: {"models": [{"name": n} for n in shows]},
            "/api/show": lambda u, b: shows[b["model"]],
        })
        client = LLMClient({})
        assert client.ollama_model() == "qwen2.5-coder:14b"
        assert llm_module.rank_models(list(shows), client.model_info) == [
            "qwen2.5-coder:14b", "gemma3:12b", "llama3:8b",
        ]
        # Each model was shown once; ranking again reads the process cache.
        assert sum(u.endswith("/api/show") for u in fake.urls) == len(shows)

    def test_family_rank_and_embedding_names(self):
        rank = llm_module.family_rank
        assert rank("qwen2.5-coder:7b") < rank("qwen3:8b") < rank("qwen2.5:7b")
        assert rank("llama3.1:8b") == rank("llama3.3:70b") < rank("gemma3:4b")
        assert rank("llama3:8b") == len(llm_module.PREFERRED_FAMILIES)
        assert llm_module.is_embedding_name("mxbai-embed-large")
        assert llm_module.is_embedding_name("bge-large:latest")
        assert not llm_module.is_embedding_name("qwen3:8b")

    def test_explicit_ollama_model_wins_and_building_a_client_probes_nothing(self, http):
        fake = http({"/api/tags": lambda u, b: {"models": [{"name": "qwen3:8b"}]}})
        client = LLMClient({"OLLAMA_MODEL": "llama3:8b"})
        assert fake.calls == []
        assert client.ollama_model() == "llama3:8b"
        assert fake.calls == []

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
        assert (client.concurrency, client.temperature, client.think, client.keep_alive) == (
            1, 0, False, "10m"
        )
        assert llm_module.ollama_concurrency({"OLLAMA_CONCURRENCY": "0"}) == 1
        assert llm_module.ollama_concurrency({"OLLAMA_CONCURRENCY": "x"}) == 1
        assert llm_module.ollama_concurrency({"OLLAMA_CONCURRENCY": "4"}) == 4
        assert llm_module.ollama_temperature({"OLLAMA_TEMPERATURE": "0.3"}) == 0.3
        assert llm_module.ollama_temperature({"OLLAMA_TEMPERATURE": "hot"}) == 0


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

    @pytest.mark.parametrize(("env", "expected_peak"), [({}, 1), ({"OLLAMA_CONCURRENCY": "2"}, 2)])
    def test_runs_at_most_ollama_concurrency_calls_at_once(self, http, env, expected_peak):
        in_flight = 0
        peak = 0
        guard = threading.Lock()

        def slow(url, body):
            nonlocal in_flight, peak
            with guard:
                in_flight += 1
                peak = max(peak, in_flight)
            time.sleep(0.05)
            with guard:
                in_flight -= 1
            return {"message": {"content": "ok"}}

        http({"/api/show": empty, "/api/chat": slow})
        client = LLMClient({"OLLAMA_HOST": "http://h", **env})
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
        assert peak == expected_peak
        assert sorted(started) == [1, 2, 3]

    def test_reuses_one_pooled_session_sized_to_the_concurrency(self, http, monkeypatch):
        sizes = []
        real = llm_module.HTTPAdapter

        def adapter(**kwargs):
            sizes.append(kwargs["pool_maxsize"])
            return real(**kwargs)

        monkeypatch.setattr(llm_module, "HTTPAdapter", adapter)
        fake = http({"/api/show": empty, "/api/chat": chat("ok")})
        client = LLMClient({"OLLAMA_HOST": "http://h", "OLLAMA_CONCURRENCY": "3"})
        client.complete("a", "s")
        client.complete("b", "s")
        assert sizes == [3]
        assert [p for p, _ in fake.mounted] == ["http://", "https://"]
        assert [u.rsplit("/", 1)[1] for u in fake.urls] == ["show", "chat", "chat"]

    def test_caches_api_show_per_host_and_model_and_retries_a_failed_lookup(self, http):
        answers = iter([FakeResponse({}, 500), {"model_info": {"x.context_length": 4096}}])
        fake = http({"/api/show": lambda u, b: next(answers), "/api/chat": chat("ok")})
        client = LLMClient({"OLLAMA_HOST": "http://h"})
        assert client.model_info("m") is None
        assert client.model_info("m").context_length == 4096
        assert LLMClient({"OLLAMA_HOST": "http://h"}).model_info("m").context_length == 4096
        assert sum(u.endswith("/api/show") for u in fake.urls) == 2


class TestInference:
    def chat_body(self, fake):
        return next(c["body"] for c in fake.calls if c["url"].endswith("/api/chat"))

    def test_sends_a_json_schema_deterministic_sampling_and_keep_alive(self, http):
        schema = {"type": "object", "properties": {"a": {"type": "integer"}}}
        fake = http({"/api/show": empty, "/api/chat": chat('{"a":1}')})
        LLMClient({"OLLAMA_HOST": "http://h"}).complete("p", "s", json=schema)
        body = self.chat_body(fake)
        assert body["format"] == schema
        assert body["options"]["temperature"] == 0
        assert body["options"]["num_predict"] == 4096
        assert body["keep_alive"] == "10m"
        assert "think" not in body  # the model does not say it can think

    def test_honours_temperature_and_keep_alive_settings(self, http):
        fake = http({"/api/show": empty, "/api/chat": chat("ok")})
        LLMClient({
            "OLLAMA_HOST": "http://h", "OLLAMA_TEMPERATURE": "0.2", "OLLAMA_KEEP_ALIVE": "-1",
        }).complete("p", "s")
        body = self.chat_body(fake)
        assert (body["options"]["temperature"], body["keep_alive"]) == (0.2, "-1")

    @pytest.mark.parametrize(("env", "think"), [({}, False), ({"OLLAMA_THINK": "true"}, True)])
    def test_turns_thinking_off_for_a_thinking_model_unless_asked(self, http, env, think):
        fake = http({
            "/api/show": lambda u, b: {"capabilities": ["completion", "thinking"]},
            "/api/chat": chat("ok"),
        })
        LLMClient({"OLLAMA_HOST": "http://h", **env}).complete("p", "s")
        assert self.chat_body(fake)["think"] is think

    def test_falls_back_to_plain_json_when_an_older_ollama_rejects_a_schema(self, http):
        formats = []

        def reply(url, body):
            formats.append(body["format"])
            if isinstance(body["format"], dict):
                return FakeResponse({"error": "invalid format"}, 400)
            return {"message": {"content": "{}"}}

        http({"/api/show": empty, "/api/chat": reply})
        schema = {"type": "object"}
        client = LLMClient({"OLLAMA_HOST": "http://old"})
        assert client.complete("p", "s", json=schema).status == "ok"
        assert client.complete("p", "s", json=schema).status == "ok"
        # The 400 is remembered for the host: the second call goes straight to "json".
        assert formats == [schema, "json", "json"]

    def test_a_400_without_a_schema_is_a_fallback(self, http):
        http({"/api/show": empty, "/api/chat": lambda u, b: FakeResponse({}, 400)})
        result = LLMClient({"OLLAMA_HOST": "http://h"}).complete("p", "s", json=True)
        assert result.status == "fallback"

    def test_self_hosted_sends_temperature_0(self, http):
        fake = http({"/v1/chat/completions": lambda u, b: {"choices": [{"message": {"content": "y"}}]}})
        LLMClient(
            {"LLM_PROVIDER": "selfhosted", "LLM_BASE_URL": "http://v/v1", "LLM_MODEL": "m"}
        ).complete("p", "s")
        assert fake.calls[0]["body"]["temperature"] == 0

    def test_logs_ollama_token_counts_and_time(self, http, caplog):
        http({"/api/show": empty, "/api/chat": lambda u, b: {
            "message": {"content": "ok"}, "prompt_eval_count": 812, "eval_count": 64,
            "total_duration": 2_345_000_000,
        }})
        with caplog.at_level("INFO", logger="aws_finops_agent.llm"):
            LLMClient({"OLLAMA_HOST": "http://h", "OLLAMA_MODEL": "m"}).complete("p", "s")
        assert "Ollama m: prompt_eval_count=812 eval_count=64 total_duration=2345ms" in caplog.text


class TestContextPlanning:
    def show(self, trained):
        return {"/api/show": lambda u, b: {"model_info": {"x.context_length": trained}},
                "/api/chat": chat("ok")}

    @pytest.mark.parametrize(("chars", "bucket"), [
        (1_000, 8192), (14_336, 8192), (14_337, 16384), (43_009, 24576), (80_000, 32768),
        (500_000, 32768),
    ])
    def test_picks_the_smallest_bucket_holding_the_prompt_and_a_reply(self, http, chars, bucket):
        http(self.show(131072))
        client = LLMClient({"OLLAMA_HOST": "http://h"})
        assert client.plan_context(chars) == bucket
        assert client.context_tokens() == bucket

    def test_caps_the_bucket_at_the_trained_context_and_the_reply_at_a_quarter(self, http):
        fake = http(self.show(8192))
        client = LLMClient({"OLLAMA_HOST": "http://h"})
        assert client.plan_context(40_000) == 8192
        client.complete("p", "s")
        options = next(c["body"] for c in fake.calls if c["url"].endswith("/chat"))["options"]
        assert (options["num_ctx"], options["num_predict"]) == (8192, 2048)

    def test_an_explicit_ollama_num_ctx_is_kept_as_is(self, http):
        http(self.show(131072))
        client = LLMClient({"OLLAMA_HOST": "http://h", "OLLAMA_NUM_CTX": "20000"})
        assert client.plan_context(1_000) == 20000
        http(self.show(8192))
        llm_module._SHOW_CACHE.clear()
        capped = LLMClient({"OLLAMA_HOST": "http://h", "OLLAMA_NUM_CTX": "20000"})
        assert capped.plan_context(1_000) == 8192

    def test_every_call_after_planning_sends_the_same_num_ctx(self, http):
        fake = http(self.show(131072))
        client = LLMClient({"OLLAMA_HOST": "http://h"})
        before = client.prompt_chars(48_000)
        client.plan_context(5_000)
        client.complete("a", "s")
        client.complete("b", "s")
        sent = [c["body"]["options"]["num_ctx"] for c in fake.calls if c["url"].endswith("/chat")]
        assert sent == [8192, 8192]
        # Batch sizing and capacity still follow what the model can hold, not the planned bucket.
        assert client.prompt_chars(48_000) == before
        assert client.capacity_tokens() == 24576

    def test_no_planning_for_a_self_hosted_server(self, http):
        http()
        client = LLMClient({"LLM_PROVIDER": "selfhosted", "LLM_BASE_URL": "http://v"})
        assert client.plan_context(1_000) is None
        assert client.context_tokens() is None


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
