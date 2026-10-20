"""Unit tests for the Google gateway OAuth provider."""

from __future__ import annotations

import logging
from unittest.mock import AsyncMock, patch

import pytest
from fastmcp import settings as fastmcp_settings
from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.providers.google import GoogleProvider

from mcp_atlassian.servers.gateway_auth import (
    STATIC_TOKEN_CLIENT_ID,
    GoogleGatewayProvider,
    build_gateway_auth_provider,
    is_gateway_oauth_enabled,
)
from mcp_atlassian.servers.main import _build_auth_provider

ALLOWED = "owner@example.com"


@pytest.fixture(autouse=True)
def _isolated_fastmcp_home(monkeypatch, tmp_path):
    monkeypatch.setattr(fastmcp_settings, "home", tmp_path)


def _set_gateway_env(monkeypatch, **overrides: str) -> None:
    env = {
        "MCP_GATEWAY_OAUTH_PROVIDER": "google",
        "GOOGLE_OAUTH_CLIENT_ID": "cid.apps.googleusercontent.com",
        "GOOGLE_OAUTH_CLIENT_SECRET": "secret",
        "PUBLIC_BASE_URL": "https://mcp.example.com",
        "MCP_OAUTH_ALLOWED_EMAILS": ALLOWED,
        "MCP_GATEWAY_TOKEN": "static-token",
    }
    env.update(overrides)
    for key, value in env.items():
        monkeypatch.setenv(key, value)


def _google_token(email: str, verified: object = "true") -> AccessToken:
    return AccessToken(
        token="fastmcp-jwt",
        client_id="client",
        scopes=["openid"],
        claims={"email": email, "email_verified": verified},
    )


def test_gateway_disabled_by_default(monkeypatch):
    monkeypatch.delenv("MCP_GATEWAY_OAUTH_PROVIDER", raising=False)
    assert is_gateway_oauth_enabled() is False


def test_build_auth_provider_selects_gateway(monkeypatch):
    _set_gateway_env(monkeypatch)
    monkeypatch.delenv("ATLASSIAN_OAUTH_PROXY_ENABLE", raising=False)
    provider = _build_auth_provider()
    assert isinstance(provider, GoogleGatewayProvider)


def test_gateway_conflicts_with_atlassian_proxy(monkeypatch):
    _set_gateway_env(monkeypatch)
    monkeypatch.setenv("ATLASSIAN_OAUTH_PROXY_ENABLE", "true")
    with pytest.raises(ValueError, match="cannot be enabled together"):
        _build_auth_provider()


@pytest.mark.parametrize(
    "missing",
    [
        "GOOGLE_OAUTH_CLIENT_ID",
        "GOOGLE_OAUTH_CLIENT_SECRET",
        "PUBLIC_BASE_URL",
        "MCP_OAUTH_ALLOWED_EMAILS",
    ],
)
def test_build_fails_closed_without_required_env(monkeypatch, missing):
    _set_gateway_env(monkeypatch)
    monkeypatch.setenv(missing, "")
    with pytest.raises(ValueError, match=missing):
        build_gateway_auth_provider()


@pytest.mark.asyncio
async def test_static_token_accepted(monkeypatch):
    _set_gateway_env(monkeypatch)
    provider = build_gateway_auth_provider()
    token = await provider.verify_token("static-token")
    assert token is not None
    assert token.client_id == STATIC_TOKEN_CLIENT_ID
    assert set(provider.required_scopes or []) <= set(token.scopes)


@pytest.mark.asyncio
async def test_static_token_disabled_when_unset(monkeypatch):
    _set_gateway_env(monkeypatch, MCP_GATEWAY_TOKEN="")
    provider = build_gateway_auth_provider()
    with patch.object(
        GoogleProvider, "load_access_token", AsyncMock(return_value=None)
    ):
        assert await provider.verify_token("static-token") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("email", "verified", "accepted"),
    [
        (ALLOWED, "true", True),
        ("Owner@Example.com", True, True),
        (ALLOWED, "false", False),
        ("intruder@example.com", "true", False),
        ("", "true", False),
    ],
)
async def test_google_token_allowlist(monkeypatch, email, verified, accepted):
    _set_gateway_env(monkeypatch)
    provider = build_gateway_auth_provider()
    with patch.object(
        GoogleProvider,
        "load_access_token",
        AsyncMock(return_value=_google_token(email, verified)),
    ):
        result = await provider.verify_token("fastmcp-jwt")
    assert (result is not None) is accepted


@pytest.mark.asyncio
async def test_invalid_google_token_rejected(monkeypatch):
    _set_gateway_env(monkeypatch)
    provider = build_gateway_auth_provider()
    with patch.object(
        GoogleProvider, "load_access_token", AsyncMock(return_value=None)
    ):
        assert await provider.verify_token("garbage") is None


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("email", "verified", "reason"),
    [
        ("intruder@example.com", "true", "not in allowlist"),
        (ALLOWED, "false", "email not verified"),
    ],
)
async def test_rejection_log_omits_email(monkeypatch, caplog, email, verified, reason):
    _set_gateway_env(monkeypatch)
    provider = build_gateway_auth_provider()
    with (
        caplog.at_level(logging.WARNING, logger="mcp-atlassian.server.gateway_auth"),
        patch.object(
            GoogleProvider,
            "load_access_token",
            AsyncMock(return_value=_google_token(email, verified)),
        ),
    ):
        assert await provider.verify_token("fastmcp-jwt") is None
    assert reason in caplog.text
    assert email not in caplog.text
