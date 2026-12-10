"""Strict environment separation for Zerodha Kite Connect v3 (`ZERODHA___STK`).

Grounded verbatim in official Zerodha Kite Connect v3 documentation & Support FAQs:
- `https://kite.trade/docs/connect/v3/`
- `https://support.zerodha.com/category/trading-and-markets/general-kite/kite-api/articles/api-sandbox`
  ("Does Zerodha offer an API sandbox environment? No, Zerodha does not offer an API sandbox
  environment, but Zerodha offers Kite Connect API.")
- `https://support.zerodha.com/category/trading-and-markets/general-kite/kite-api/articles/kite-connect-api-faqs`
  ("3. Does Zerodha offer a sandbox environment? No. Zerodha does not offer a sandbox environment
  for Kite Connect.")

Environment rules enforced here (fixing legacy `auth.py:3-4` where
`SANDBOX_BASE_URL == LIVE_BASE_URL` pointed `paper=True` directly at `https://api.kite.trade`):
1. `live`:
   - REST root: `https://api.kite.trade`
   - OAuth v3 login URL: `https://kite.zerodha.com/connect/login`
   - WebSocket root: `wss://ws.kite.trade`
2. `paper`:
   - Strictly isolated from live Zerodha hosts (`api.kite.trade`, `kite.zerodha.com`,
     `ws.kite.trade`, `kite.trade`, `developers.kite.trade`).
   - Local mock wire endpoints default to `https://mock.kite.local` and `wss://mock.kite.local`
     (only `localhost`, `127.0.0.1`, `mock.kite.local`, `test.kite.local` are permitted).
3. `sandbox` / `testnet` / `uat` / `staging`:
   - Unavailable on Zerodha Kite Connect v3; rejected fail-closed with `ContractError` so callers
     never mistake production endpoints or local simulation for a broker-hosted sandbox.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlparse

from bt_api_base.contracts.errors import ContractError

ZerodhaEnvironment = Literal["live", "paper"]

LIVE_REST_BASE_URL = "https://api.kite.trade"
LIVE_LOGIN_URL = "https://kite.zerodha.com/connect/login"
LIVE_WS_URL = "wss://ws.kite.trade"

PAPER_MOCK_REST_BASE_URL = "https://mock.kite.local"
PAPER_MOCK_LOGIN_URL = "https://mock.kite.local/connect/login"
PAPER_MOCK_WS_URL = "wss://mock.kite.local"

_LIVE_HOSTS: frozenset[str] = frozenset(
    {
        "api.kite.trade",
        "ws.kite.trade",
        "kite.zerodha.com",
        "kite.trade",
        "www.kite.trade",
        "developers.kite.trade",
        "zerodha.com",
        "www.zerodha.com",
    }
)

_LOCAL_MOCK_HOSTS: frozenset[str] = frozenset(
    {
        "localhost",
        "127.0.0.1",
        "mock.kite.local",
        "test.kite.local",
    }
)

_UNAVAILABLE_SANDBOX_TOKENS: frozenset[str] = frozenset(
    {
        "sandbox",
        "testnet",
        "uat",
        "staging",
    }
)

__all__ = [
    "LIVE_LOGIN_URL",
    "LIVE_REST_BASE_URL",
    "LIVE_WS_URL",
    "PAPER_MOCK_LOGIN_URL",
    "PAPER_MOCK_REST_BASE_URL",
    "PAPER_MOCK_WS_URL",
    "ZerodhaEndpointProfile",
    "ZerodhaEnvironment",
    "parse_zerodha_environment",
    "resolve_endpoint_profile",
    "validate_environment_url",
]


@dataclass(frozen=True, slots=True)
class ZerodhaEndpointProfile:
    """Resolved endpoint URLs for a concrete Zerodha Kite Connect v3 environment."""

    environment: ZerodhaEnvironment
    rest_base_url: str
    login_url: str
    ws_url: str

    @property
    def is_live(self) -> bool:
        return self.environment == "live"

    @property
    def is_paper(self) -> bool:
        return self.environment == "paper"


def parse_zerodha_environment(
    raw_environment: str | None = None,
    *,
    paper: bool | None = None,
) -> ZerodhaEnvironment:
    """Normalize environment string / `paper` flag fail-closed.

    Zerodha Kite Connect provides NO public broker-hosted sandbox/UAT environment;
    requesting `'sandbox'`, `'testnet'`, `'uat'`, or `'staging'` raises `ContractError`.
    """
    if raw_environment is not None and str(raw_environment).strip():
        token = str(raw_environment).strip().lower()
        if token in _UNAVAILABLE_SANDBOX_TOKENS:
            raise ContractError(
                f"[ZERODHA] Broker-hosted {raw_environment!r} environment is unavailable on "
                "Zerodha Kite Connect v3 (no official sandbox/UAT server exists); use 'live' for "
                "real Kite Connect hosts or 'paper' for isolated local paper execution"
            )
        if token in {"live", "prod", "production"}:
            resolved: ZerodhaEnvironment = "live"
        elif token in {"paper", "demo", "local_paper", "sim"}:
            resolved = "paper"
        else:
            raise ContractError(
                f"[ZERODHA] Unsupported environment {raw_environment!r}; "
                "expected 'live'/'production' or 'paper'/'local_paper'"
            )
        if paper is True and resolved == "live":
            raise ContractError(
                "[ZERODHA] Conflicting environment config: paper=True with environment='live'"
            )
        if paper is False and resolved == "paper":
            raise ContractError(
                "[ZERODHA] Conflicting environment config: paper=False with environment='paper'"
            )
        return resolved

    if paper is False:
        return "live"
    return "paper"


_ALLOWED_LIVE_ENDPOINT_HOSTS: frozenset[str] = frozenset(
    {
        "api.kite.trade",
        "ws.kite.trade",
        "kite.zerodha.com",
    }
)


def validate_environment_url(
    environment: ZerodhaEnvironment,
    url: str,
    *,
    label: str = "rest_base_url",
    allow_custom_host: bool = False,
) -> str:
    """Ensure a configured URL matches `environment` without leaking credentials or cross-wiring."""
    raw_str = str(url if url is not None else "")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
        raise ContractError(f"[ZERODHA] {label} contains illegal control characters")
    cleaned = raw_str.strip().rstrip("/")
    if not cleaned:
        raise ContractError(f"[ZERODHA] {label} must not be empty")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"https", "wss", "http", "ws"} or not host:
        raise ContractError(f"[ZERODHA] Invalid {label} URL: {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ContractError(f"[ZERODHA] {label} must not embed userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ContractError(f"[ZERODHA] {label} base URL must not contain query or fragment")
    if scheme in {"http", "ws"} and host not in _LOCAL_MOCK_HOSTS:
        raise ContractError(
            f"[ZERODHA] Non-TLS {label} {url!r} is forbidden outside local test hosts"
        )
    if environment == "paper" and host in _LIVE_HOSTS:
        raise ContractError(
            f"[ZERODHA] Environment 'paper' is forbidden from targeting live Kite host {host!r}"
        )
    if environment == "paper" and host not in _LOCAL_MOCK_HOSTS:
        raise ContractError(
            f"[ZERODHA] Environment 'paper' only allows local mock hosts "
            f"{sorted(_LOCAL_MOCK_HOSTS)}, got {host!r}"
        )
    if environment == "live" and not allow_custom_host and host not in _ALLOWED_LIVE_ENDPOINT_HOSTS:
        raise ContractError(
            f"[ZERODHA] Untrusted live {label} host {host!r}; official Kite hosts are "
            f"{sorted(_ALLOWED_LIVE_ENDPOINT_HOSTS)} (set allow_custom_host=True to override)"
        )
    return cleaned


def resolve_endpoint_profile(
    environment: ZerodhaEnvironment = "paper",
    *,
    custom_rest_url: str | None = None,
    custom_login_url: str | None = None,
    custom_ws_url: str | None = None,
    allow_custom_host: bool = False,
) -> ZerodhaEndpointProfile:
    """Resolve and validate the complete Kite Connect v3 URL set for `environment`."""
    if environment == "live":
        rest_url = LIVE_REST_BASE_URL
        login_url = LIVE_LOGIN_URL
        ws_url = LIVE_WS_URL
    else:
        rest_url = PAPER_MOCK_REST_BASE_URL
        login_url = PAPER_MOCK_LOGIN_URL
        ws_url = PAPER_MOCK_WS_URL

    if custom_rest_url is not None and custom_rest_url.strip():
        rest_url = validate_environment_url(
            environment,
            custom_rest_url,
            label="custom_rest_url",
            allow_custom_host=allow_custom_host,
        )
    else:
        rest_url = validate_environment_url(environment, rest_url, label="rest_base_url")

    if custom_login_url is not None and custom_login_url.strip():
        login_url = validate_environment_url(
            environment,
            custom_login_url,
            label="custom_login_url",
            allow_custom_host=allow_custom_host,
        )
    else:
        login_url = validate_environment_url(environment, login_url, label="login_url")

    if custom_ws_url is not None and custom_ws_url.strip():
        ws_url = validate_environment_url(
            environment,
            custom_ws_url,
            label="custom_ws_url",
            allow_custom_host=allow_custom_host,
        )
    else:
        ws_url = validate_environment_url(environment, ws_url, label="ws_url")

    return ZerodhaEndpointProfile(
        environment=environment,
        rest_base_url=rest_url,
        login_url=login_url,
        ws_url=ws_url,
    )
