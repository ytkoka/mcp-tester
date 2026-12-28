"""Connection failures name their cause, and never the URL (it can carry a credential)."""

import asyncio
import io

import httpx
import pytest
from fastapi.testclient import TestClient

import cli
import main

URL = "https://mcp.example.com/mcp?api_key=SECRET123"


def _status_error(code: int) -> httpx.HTTPStatusError:
    req = httpx.Request("POST", URL)
    with pytest.raises(httpx.HTTPStatusError) as e:
        httpx.Response(code, request=req).raise_for_status()
    assert "SECRET123" in str(e.value)  # what httpx says on its own
    return e.value


def _group(*errors: Exception) -> ExceptionGroup:
    return ExceptionGroup("unhandled errors in a TaskGroup", list(errors))


@pytest.mark.parametrize("error,expected", [
    (_status_error(401), "HTTP 401 Unauthorized (check the credentials)"),
    (_status_error(403), "HTTP 403 Forbidden (check the credentials)"),
    (_status_error(500), "HTTP 500 Internal Server Error"),
    (httpx.ConnectError("All connection attempts failed"), "All connection attempts failed"),
    (asyncio.TimeoutError(), "timed out"),
    (httpx.ReadTimeout(""), "ReadTimeout"),
    (_group(_group(_status_error(401))), "HTTP 401 Unauthorized (check the credentials)"),
    (_group(ValueError("a"), ValueError("a"), ValueError("b")), "a; b"),
])
def test_describe_error(error, expected):
    assert main.describe_error(error) == expected


@pytest.fixture
def rejecting_server(monkeypatch):
    async def reject(url, headers):
        raise _group(_status_error(401))

    async def safe(url):
        return None
    monkeypatch.setattr(main, "_connect_streamable", reject)
    monkeypatch.setattr(main, "_connect_sse", reject)
    monkeypatch.setattr(main, "_assert_safe_url", safe)


@pytest.mark.parametrize("transport", ["auto", "streamable_http", "sse"])
def test_cli_and_ui_show_the_cause(rejecting_server, transport):
    err = io.StringIO()
    assert cli.main([URL, "--transport", transport], stdout=io.StringIO(), stderr=err) == cli.EXIT_ERROR
    main.limiter.enabled = False
    try:
        r = TestClient(main.app).post("/api/connect", json={"url": URL, "transport": transport})
    finally:
        main.limiter.enabled = True
    assert r.status_code == 400
    for text in (err.getvalue(), r.json()["error"]):
        assert "HTTP 401 Unauthorized" in text
        assert "TaskGroup" not in text and "SECRET123" not in text


def test_token_endpoint_failure_is_named(monkeypatch):
    async def safe(url):
        return None

    async def post(self, url, **kwargs):
        return httpx.Response(401, request=httpx.Request("POST", url))
    monkeypatch.setattr(main, "_assert_safe_url", safe)
    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    auth = main.AuthConfig(type="oauth2_cc", oauth_token_url="https://auth.example.com/token?k=SECRET123",
                           oauth_client_id="c", oauth_client_secret="s")
    with pytest.raises(RuntimeError) as e:
        asyncio.run(main.build_headers(auth))
    assert str(e.value) == "OAuth token request failed: HTTP 401 Unauthorized (check the credentials)"
