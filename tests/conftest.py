import os

import pytest


@pytest.fixture
def aws_env(monkeypatch, tmp_path):
    """Isolate boto3 from the developer's ~/.aws and environment; no metadata endpoint calls.

    Returns a function that writes the shared config and credentials files.
    """
    for name in list(os.environ):
        if name.startswith("AWS_"):
            monkeypatch.delenv(name)
    config = tmp_path / "config"
    credentials = tmp_path / "credentials"
    config.write_text("")
    credentials.write_text("[default]\naws_access_key_id = chain\naws_secret_access_key = s\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(credentials))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")

    def write(config_body: str | None = None, credentials_body: str | None = None) -> None:
        if config_body is not None:
            config.write_text(config_body)
        if credentials_body is not None:
            credentials.write_text(credentials_body)

    return write


@pytest.fixture(autouse=True)
def _fresh_llm_caches():
    """The LLM client caches /api/show answers per process; each test starts empty."""
    from aws_finops_agent import llm

    llm._SHOW_CACHE.clear()
    llm._SCHEMA_REJECTED.clear()
    yield
    llm._SHOW_CACHE.clear()
    llm._SCHEMA_REJECTED.clear()


@pytest.fixture(autouse=True)
def _no_persistent_price_cache(monkeypatch, tmp_path):
    """Tests price in memory only unless they turn the SQLite cache on; never ~/.cache."""
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE", "off")
    monkeypatch.setenv("FINOPS_AGENT_PRICE_CACHE_PATH", str(tmp_path / "prices.sqlite"))
