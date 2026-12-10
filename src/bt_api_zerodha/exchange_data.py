"""Official Zerodha Kite Connect v3 `ExchangeData` metadata & complete REST endpoint catalog.

Grounded 1-to-1 in official Kite Connect v3 documentation & `zerodha/pykiteconnect`:
- `https://kite.trade/docs/connect/v3/`
- `https://github.com/zerodha/pykiteconnect/blob/master/kiteconnect/connect.py`

Fixes legacy `exchange_data.py` defects:
1. Legacy `SANDBOX_BASE_URL == LIVE_BASE_URL == "https://api.kite.trade"` and
   `SANDBOX_WSS_URL == LIVE_WSS_URL == "wss://ws.kite.trade"` routed `paper=True` directly to live
   Zerodha servers. Now `environment='live'` resolves `https://api.kite.trade` &
   `wss://ws.kite.trade`, `environment='paper'` resolves isolated `https://mock.kite.local` &
   `wss://mock.kite.local`, and `sandbox`/`testnet`/`uat` fail closed.
2. Legacy `kline_periods = {"1Min": "minute", "1D": "day", "1W": "week"}` contained fake `"week"`
   (unsupported by Kite Historical API) and omitted `3minute`, `5minute`, `10minute`, `15minute`,
   `30minute`, and `60minute`. Replaced with the exact 8 official Kite Historical intervals.
3. Distinguishes form-encoded (`application/x-www-form-urlencoded`, default for Kite POST/PUT)
   from JSON POST endpoints (`/margins/orders`, `/margins/basket`, `/charges/orders`).
"""

from __future__ import annotations

from typing import Any
from urllib.parse import unquote

from bt_api_base.adapter.transport import PayloadEncoding
from bt_api_base.containers.exchanges.exchange_data import ExchangeData
from bt_api_base.contracts.errors import ContractError

from bt_api_zerodha.environment import (
    ZerodhaEndpointProfile,
    ZerodhaEnvironment,
    parse_zerodha_environment,
    resolve_endpoint_profile,
)

# Official Kite Connect v3 REST catalog: key -> (HTTP_METHOD, path_template, payload_encoding)
OFFICIAL_ZERODHA_ENDPOINTS: dict[str, tuple[str, str, PayloadEncoding]] = {
    # 1. Session & User APIs (`https://kite.trade/docs/connect/v3/user/`)
    "session_token": ("POST", "/session/token", "form"),
    "session_refresh_token": ("POST", "/session/refresh_token", "form"),
    "session_logout": ("DELETE", "/session/token", "query"),
    "user_profile": ("GET", "/user/profile", "query"),
    "user_margins": ("GET", "/user/margins", "query"),
    "user_margins_segment": ("GET", "/user/margins/{segment}", "query"),
    # 2. Orders & Trades APIs (`https://kite.trade/docs/connect/v3/orders/`)
    "place_order": ("POST", "/orders/{variety}", "form"),
    "modify_order": ("PUT", "/orders/{variety}/{order_id}", "form"),
    "cancel_order": ("DELETE", "/orders/{variety}/{order_id}", "query"),
    "get_orders": ("GET", "/orders", "query"),
    "get_order_history": ("GET", "/orders/{order_id}", "query"),
    "get_trades": ("GET", "/trades", "query"),
    "get_order_trades": ("GET", "/orders/{order_id}/trades", "query"),
    # 3. Portfolio, Holdings & Positions (`https://kite.trade/docs/connect/v3/portfolio/`)
    "portfolio_holdings": ("GET", "/portfolio/holdings", "query"),
    "portfolio_holdings_auctions": ("GET", "/portfolio/holdings/auctions", "query"),
    "portfolio_positions": ("GET", "/portfolio/positions", "query"),
    "convert_position": ("PUT", "/portfolio/positions", "form"),
    # 4. Market Quotes & Instruments (`https://kite.trade/docs/connect/v3/market-quotes/`)
    "instruments_all": ("GET", "/instruments", "query"),
    "instruments_exchange": ("GET", "/instruments/{exchange}", "query"),
    "market_quote": ("GET", "/quote", "query"),
    "market_quote_ohlc": ("GET", "/quote/ohlc", "query"),
    "market_quote_ltp": ("GET", "/quote/ltp", "query"),
    # 5. Historical Candle Data (`https://kite.trade/docs/connect/v3/historical/`)
    "historical_candles": (
        "GET",
        "/instruments/historical/{instrument_token}/{interval}",
        "query",
    ),
    # 6. GTT - Good Till Triggered (`https://kite.trade/docs/connect/v3/gtt/`)
    "gtt_place": ("POST", "/gtt/triggers", "form"),
    "gtt_list": ("GET", "/gtt/triggers", "query"),
    "gtt_info": ("GET", "/gtt/triggers/{trigger_id}", "query"),
    "gtt_modify": ("PUT", "/gtt/triggers/{trigger_id}", "form"),
    "gtt_delete": ("DELETE", "/gtt/triggers/{trigger_id}", "query"),
    # 7. Margin & Charges Calculation (`https://kite.trade/docs/connect/v3/margins/` — JSON POST!)
    "order_margins": ("POST", "/margins/orders", "json"),
    "basket_margins": ("POST", "/margins/basket", "json"),
    "order_charges": ("POST", "/charges/orders", "json"),
    # 8. Price Alerts (`https://kite.trade/docs/connect/v3/alerts/`)
    "alerts_create": ("POST", "/alerts", "form"),
    "alerts_list": ("GET", "/alerts", "query"),
    "alerts_info": ("GET", "/alerts/{uuid}", "query"),
    "alerts_modify": ("PUT", "/alerts/{uuid}", "form"),
    "alerts_delete": ("DELETE", "/alerts", "query"),
    "alerts_history": ("GET", "/alerts/{uuid}/history", "query"),
    # 9. Mutual Funds Read Endpoints (`https://kite.trade/docs/connect/v3/mutual-funds/`)
    "mf_orders": ("GET", "/mf/orders", "query"),
    "mf_order_info": ("GET", "/mf/orders/{order_id}", "query"),
    "mf_sips": ("GET", "/mf/sips", "query"),
    "mf_holdings": ("GET", "/mf/holdings", "query"),
    "mf_instruments": ("GET", "/mf/instruments", "query"),
    # Standard bt_api aliases mapped strictly to verified official Kite Connect v3 endpoints
    "get_account": ("GET", "/user/margins", "query"),
    "get_balance": ("GET", "/user/margins", "query"),
    "get_position": ("GET", "/portfolio/positions", "query"),
    "get_tick": ("GET", "/quote", "query"),
    "get_depth": ("GET", "/quote", "query"),
    "get_kline": (
        "GET",
        "/instruments/historical/{instrument_token}/{interval}",
        "query",
    ),
    "get_exchange_info": ("GET", "/instruments", "query"),
    "make_order": ("POST", "/orders/{variety}", "form"),
    "amend_order": ("PUT", "/orders/{variety}/{order_id}", "form"),
    "query_order": ("GET", "/orders/{order_id}", "query"),
    "get_open_orders": ("GET", "/orders", "query"),
    "get_deals": ("GET", "/trades", "query"),
}

OFFICIAL_ZERODHA_KLINE_PERIODS: dict[str, str] = {
    "1m": "minute",
    "3m": "3minute",
    "5m": "5minute",
    "10m": "10minute",
    "15m": "15minute",
    "30m": "30minute",
    "1h": "60minute",
    "1d": "day",
}

__all__ = [
    "OFFICIAL_ZERODHA_ENDPOINTS",
    "OFFICIAL_ZERODHA_KLINE_PERIODS",
    "ZerodhaExchangeData",
    "ZerodhaExchangeDataStock",
]


class ZerodhaExchangeData(ExchangeData):
    """Official Kite Connect v3 exchange metadata with strict `paper` vs `live` separation."""

    def __init__(
        self,
        asset_type: str = "STK",
        *,
        paper: bool | None = None,
        environment: str | None = None,
        custom_rest_url: str | None = None,
        custom_login_url: str | None = None,
        custom_ws_url: str | None = None,
        allow_custom_host: bool = False,
    ) -> None:
        super().__init__()
        self.exchange_name = "ZERODHA"
        self.asset_type = str(asset_type or "STK").strip().upper()
        self.environment: ZerodhaEnvironment = parse_zerodha_environment(
            environment,
            paper=paper,
        )
        self.paper: bool = self.environment != "live"
        self.profile: ZerodhaEndpointProfile = resolve_endpoint_profile(
            self.environment,
            custom_rest_url=custom_rest_url,
            custom_login_url=custom_login_url,
            custom_ws_url=custom_ws_url,
            allow_custom_host=allow_custom_host,
        )
        self.rest_url = self.profile.rest_base_url
        self.login_url = self.profile.login_url
        self.wss_url = self.profile.ws_url
        # Kite Connect v3 delivers order postbacks over the same wss://ws.kite.trade text frames
        self.acct_wss_url = self.profile.ws_url
        self.rest_methods: dict[str, str] = {
            k: method for k, (method, _path, _enc) in OFFICIAL_ZERODHA_ENDPOINTS.items()
        }
        self.rest_paths: dict[str, str] = {
            k: path for k, (_method, path, _enc) in OFFICIAL_ZERODHA_ENDPOINTS.items()
        }
        self.rest_encodings: dict[str, PayloadEncoding] = {
            k: enc for k, (_method, _path, enc) in OFFICIAL_ZERODHA_ENDPOINTS.items()
        }
        self.kline_periods: dict[str, str] = dict(OFFICIAL_ZERODHA_KLINE_PERIODS)
        self.reverse_kline_periods: dict[str, str] = {v: k for k, v in self.kline_periods.items()}
        self.legal_currency = ["INR"]

    def get_rest_method(self, key: str) -> str:
        method = self.rest_methods.get(key)
        if not method:
            raise ContractError(f"[{self.exchange_name}] Unknown REST endpoint key {key!r}")
        return method

    def get_rest_encoding(self, key: str) -> PayloadEncoding:
        enc = self.rest_encodings.get(key)
        if not enc:
            raise ContractError(f"[{self.exchange_name}] Unknown REST endpoint key {key!r}")
        return enc

    @staticmethod
    def _sanitize_path_segment(name: str, value: Any) -> str:
        if value is None or isinstance(value, bool):
            raise ContractError(f"[ZERODHA] Invalid REST path parameter {name}={value!r}")
        raw = str(value)
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw):
            raise ContractError(
                f"[ZERODHA] REST path parameter {name!r} contains control characters"
            )
        cleaned = raw.strip()
        if not cleaned:
            raise ContractError(f"[ZERODHA] REST path parameter {name!r} must not be empty")
        unquoted = unquote(cleaned)
        for candidate in (cleaned, unquoted):
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
                raise ContractError(
                    f"[ZERODHA] Encoded control character in REST path parameter {name!r}"
                )
            if (
                candidate in {".", ".."}
                or ".." in candidate
                or any(sep in candidate for sep in ("/", "\\", "?", "#", "{", "}"))
            ):
                raise ContractError(
                    f"[ZERODHA] Illegal path traversal or delimiter in {name}={value!r}"
                )
        return cleaned

    def get_rest_path(self, key: str, **params: Any) -> str:
        path = self.rest_paths.get(key)
        if not path:
            raise ContractError(f"[{self.exchange_name}] Unknown REST endpoint key {key!r}")
        clean_params = {k: self._sanitize_path_segment(k, v) for k, v in params.items()}
        try:
            formatted = path.format(**clean_params) if clean_params else path
        except KeyError as exc:
            raise ContractError(
                f"[{self.exchange_name}] Missing required path parameter {exc} for {key!r}"
            ) from exc
        if "{" in formatted or "}" in formatted:
            raise ContractError(
                f"[{self.exchange_name}] Unformatted path placeholder in {formatted!r} for {key!r}"
            )
        return formatted

    def get_rest_url(self, key: str, **params: str) -> tuple[str, str]:
        method = self.get_rest_method(key)
        path = self.get_rest_path(key, **params)
        return method, f"{self.rest_url}{path}"


class ZerodhaExchangeDataStock(ZerodhaExchangeData):
    """`ZERODHA___STK` exchange metadata."""

    def __init__(
        self,
        *,
        paper: bool | None = None,
        environment: str | None = None,
        custom_rest_url: str | None = None,
        custom_login_url: str | None = None,
        custom_ws_url: str | None = None,
        allow_custom_host: bool = False,
    ) -> None:
        super().__init__(
            asset_type="STK",
            paper=paper,
            environment=environment,
            custom_rest_url=custom_rest_url,
            custom_login_url=custom_login_url,
            custom_ws_url=custom_ws_url,
            allow_custom_host=allow_custom_host,
        )
