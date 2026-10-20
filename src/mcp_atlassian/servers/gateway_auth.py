"""Google OAuth gate for single-operator HTTP deployments.

MCP clients that require standard OAuth (e.g. Gemini) sign in with Google.
Only allowlisted, verified Google accounts are accepted; the Google identity is
used to admit the caller, while Atlassian calls keep using the operator's global
credentials (.env PAT). An optional static bearer token is also accepted so
existing clients configured with a fixed gateway token keep working.
"""

from __future__ import annotations

import hmac
import logging
import os
from typing import Any

from fastmcp.server.auth.auth import AccessToken
from fastmcp.server.auth.providers.google import GoogleProvider

from .oauth_proxy import parse_env_list

logger = logging.getLogger("mcp-atlassian.server.gateway_auth")

GATEWAY_OAUTH_PROVIDER_ENV = "MCP_GATEWAY_OAUTH_PROVIDER"
STATIC_TOKEN_CLIENT_ID = "mcp-gateway-static-token"  # noqa: S105
GOOGLE_SCOPES = ["openid", "email"]


def is_gateway_oauth_enabled() -> bool:
    """Return True when a gateway OAuth provider (identity only) is configured."""
    return os.getenv(GATEWAY_OAUTH_PROVIDER_ENV, "").strip().lower() == "google"


class GoogleGatewayProvider(GoogleProvider):
    """GoogleProvider restricted to an email allowlist, plus a static token."""

    def __init__(
        self,
        *,
        allowed_emails: list[str],
        static_token: str | None = None,
        **kwargs: Any,
    ) -> None:
        """Initialize the provider.

        Args:
            allowed_emails: Google accounts allowed to use the server.
            static_token: Optional fixed bearer token accepted as-is.
            **kwargs: Passed through to GoogleProvider.
        """
        super().__init__(**kwargs)
        self._allowed_emails = {email.lower() for email in allowed_emails}
        self._static_token = static_token.encode() if static_token else None

    async def load_access_token(self, token: str) -> AccessToken | None:  # type: ignore[override]
        """Accept the static token, or a Google token from an allowlisted account."""
        if self._static_token and hmac.compare_digest(
            token.encode(), self._static_token
        ):
            return AccessToken(
                token=token,
                client_id=STATIC_TOKEN_CLIENT_ID,
                scopes=list(self.required_scopes or []),
                expires_at=None,
                claims={"sub": STATIC_TOKEN_CLIENT_ID},
            )

        access_token = await super().load_access_token(token)
        if access_token is None:
            return None

        email = str(access_token.claims.get("email") or "").lower()
        verified = str(access_token.claims.get("email_verified")).lower() == "true"
        if not verified or email not in self._allowed_emails:
            # Do not log the address itself: rejected callers are arbitrary
            # Google users, and their emails would end up in server logs.
            logger.warning(
                "Rejected Google account (%s)",
                "email not verified" if not verified else "not in allowlist",
            )
            return None
        return access_token


def build_gateway_auth_provider() -> GoogleGatewayProvider:
    """Build the Google gateway provider from environment variables.

    Fails closed: missing client credentials, base URL or allowlist raise
    ValueError instead of starting an unprotected server.
    """
    client_id = os.getenv("GOOGLE_OAUTH_CLIENT_ID")
    client_secret = os.getenv("GOOGLE_OAUTH_CLIENT_SECRET")
    base_url = os.getenv("PUBLIC_BASE_URL")
    allowed_emails = parse_env_list(os.getenv("MCP_OAUTH_ALLOWED_EMAILS")) or []

    missing = [
        name
        for name, value in (
            ("GOOGLE_OAUTH_CLIENT_ID", client_id),
            ("GOOGLE_OAUTH_CLIENT_SECRET", client_secret),
            ("PUBLIC_BASE_URL", base_url),
            ("MCP_OAUTH_ALLOWED_EMAILS", allowed_emails),
        )
        if not value
    ]
    if missing:
        raise ValueError(
            f"{GATEWAY_OAUTH_PROVIDER_ENV}=google requires: {', '.join(missing)}"
        )

    static_token = os.getenv("MCP_GATEWAY_TOKEN") or None
    logger.info(
        "Google gateway OAuth enabled for %d allowlisted account(s); "
        "static gateway token %s",
        len(allowed_emails),
        "accepted" if static_token else "disabled",
    )
    return GoogleGatewayProvider(
        allowed_emails=allowed_emails,
        static_token=static_token,
        client_id=client_id,  # type: ignore[arg-type]
        client_secret=client_secret,
        base_url=base_url,  # type: ignore[arg-type]
        required_scopes=GOOGLE_SCOPES,
        allowed_client_redirect_uris=parse_env_list(
            os.getenv("MCP_OAUTH_ALLOWED_CLIENT_REDIRECT_URIS")
        ),
        jwt_signing_key=os.getenv("MCP_OAUTH_JWT_SIGNING_KEY") or None,
        extra_authorize_params={"prompt": "consent select_account"},
    )
