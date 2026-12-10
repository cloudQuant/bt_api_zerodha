"""Single `VenuePluginManifest` entry point for `bt_api_zerodha` under `bt_api.providers`.

Grounded 1-to-1 in official Zerodha Kite Connect v3 documentation & `zerodha/pykiteconnect`:
- `https://kite.trade/docs/connect/v3/`
- `https://github.com/zerodha/pykiteconnect`

Honest capability matrix (`ZERODHA___STK`):
- Declared capabilities (backed 100% by real Kite Connect v3 REST & WebSocket endpoints — ZERO fake
  capabilities):
  - `market_stream`: `wss://ws.kite.trade?api_key=xxx&access_token=yyy` (Big-Endian multi-packet
    binary protocol: 8B `ltp`, 28B/32B index, 44B `quote`, 184B `full` 5-depth + text JSON
    order postbacks; requires Paid Kite Connect `₹500/mo` subscription).
  - `kline_history`: `GET /instruments/historical/{instrument_token}/{interval}`
    (`minute`, `3minute`, `5minute`, `10minute`, `15minute`, `30minute`, `60minute`, `day`;
    requires Paid Kite Connect `₹500/mo` subscription; legacy fake `'1W'`/`'week'` removed).
  - `account_snapshot`: `GET /user/margins` & `GET /user/margins/{segment}` (`equity`, `commodity`)
  - `positions_snapshot`: `GET /portfolio/positions` (`net` & `day`) + `GET /portfolio/holdings`
  - `orders_snapshot`: `GET /orders` & `GET /orders/{order_id}`
  - `place_order`: `POST /orders/{variety}` (`regular`, `amo`, `co`, `iceberg`, `auction`)
  - `cancel_order`: `DELETE /orders/{variety}/{order_id}`
  - `amend_order`: `PUT /orders/{variety}/{order_id}` (`amend_semantics="amend_atomic"`)
- Intentionally EXCLUDED / marked unavailable (no fake capabilities):
  - `cancel_all`: EXCLUDED (Kite Connect v3 provides no bulk cancel-all endpoint).
  - Broker-hosted `sandbox`/`testnet`/`uat`: UNAVAILABLE (Zerodha offers no API sandbox server).
  - `bo` (Bracket Order): UNAVAILABLE (discontinued by Zerodha; use GTT two-leg OCO).
  - Headless password+TOTP login: UNAVAILABLE (prohibited by Zerodha/SEBI; OAuth `request_token`
    -> `POST /session/token` only).
  - Mutual Fund order placement (`POST /mf/orders`): UNAVAILABLE (requires direct bank payment).
"""

from __future__ import annotations

from bt_api_base.contracts.plugins import (
    MANIFEST_SCHEMA_VERSION,
    RouteDescriptor,
    VenuePluginManifest,
)
from bt_api_base.contracts.ports import (
    AccountSessionPort,
    ExecutionIdentityAssurancePort,
    MarketSessionProviderPort,
    MarketStreamPort,
    OrderPositionEvidencePort,
    SymbolCodecPort,
)

__all__ = ["build_manifest"]


def build_manifest() -> VenuePluginManifest:
    """Return the L1 `VenuePluginManifest` for Zerodha Kite Connect v3 (`ZERODHA___STK`)."""
    stk_route = RouteDescriptor(
        route_key="ZERODHA___STK",
        market_type="STK",
        feed_ref="bt_api_zerodha.feeds.stock:ZerodhaRequestDataStock",
        exchange_data_ref="bt_api_zerodha.exchange_data:ZerodhaExchangeDataStock",
        market_stream_ref="bt_api_zerodha.typed_ports:create_zerodha_market_stream_port",
        history_provider_ref=None,
        symbol_codec_ref="bt_api_zerodha.typed_ports:create_zerodha_symbol_codec",
        normalization_spec_ref="bt_api_zerodha.normalization:build_zerodha_normalization_spec",
        quantity_unit_validator_ref=("bt_api_zerodha.normalization:validate_zerodha_quantity_unit"),
        instrument_rules_mapper_ref=(
            "bt_api_zerodha.instrument_rules:project_zerodha_instrument_rules"
        ),
        direct_write_provider_ref=(
            "bt_api_zerodha.direct_write_provider:create_zerodha_direct_write_provider"
        ),
        route_driver_ref="bt_api_zerodha.live_route_driver:create_zerodha_live_route_driver",
        execution_ids_trading_day_scoped=False,
        amend_semantics="amend_atomic",
        capabilities=frozenset(
            {
                "market_stream",
                "kline_history",
                "account_snapshot",
                "positions_snapshot",
                "orders_snapshot",
                "place_order",
                "cancel_order",
                "amend_order",
            }
        ),
        typed_ports={
            SymbolCodecPort: "bt_api_zerodha.typed_ports:create_zerodha_symbol_codec",
            MarketStreamPort: "bt_api_zerodha.typed_ports:create_zerodha_market_stream_port",
            AccountSessionPort: ("bt_api_zerodha.typed_ports:create_zerodha_account_session_port"),
            MarketSessionProviderPort: (
                "bt_api_zerodha.typed_ports:create_zerodha_market_session_port"
            ),
            ExecutionIdentityAssurancePort: (
                "bt_api_zerodha.typed_ports:create_zerodha_identity_assurance_port"
            ),
            OrderPositionEvidencePort: (
                "bt_api_zerodha.typed_ports:create_zerodha_order_position_evidence_port"
            ),
        },
    )

    return VenuePluginManifest(
        venue="ZERODHA",
        schema_version=MANIFEST_SCHEMA_VERSION,
        supported_base_range=">=1.0.0,<2.0.0",
        credential_slots=(
            "api_key",
            "api_secret",
            "access_token",
            "request_token",
            "refresh_token",
            "public_token",
            "user_id",
        ),
        error_translator_ref="bt_api_zerodha.errors:ZerodhaErrorTranslator",
        routes={
            "ZERODHA___STK": stk_route,
        },
    )
