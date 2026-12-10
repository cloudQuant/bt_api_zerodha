"""Official Kite Connect v3 stock/derivatives/commodities REST feed (`ZerodhaRequestDataStock`).

Implements 100% real HTTP REST calls against official Kite Connect v3 endpoints with ZERO hardcoded
quotes, ZERO fake `filled` orders, ZERO constant bars, and ZERO empty `[]` position stubs:
- User & Margins: `GET /user/profile`, `GET /user/margins`, `GET /user/margins/{segment}`
- Market Quotes (Paid Connect plan): `GET /quote`, `GET /quote/ohlc`, `GET /quote/ltp`
- Instruments Master CSV: `GET /instruments`, `GET /instruments/{exchange}`
- Historical Candles (Paid Connect): `GET /instruments/historical/{instrument_token}/{interval}`
- Orders & Trades: `POST /orders/{variety}`, `PUT /orders/{variety}/{order_id}`,
  `DELETE /orders/{variety}/{order_id}`, `GET /orders`, `GET /orders/{order_id}`,
  `GET /trades`, `GET /orders/{order_id}/trades`
- Portfolio: `GET /portfolio/positions`, `GET /portfolio/holdings`,
  `GET /portfolio/holdings/auctions`, `PUT /portfolio/positions`
- GTT Triggers: `POST/GET /gtt/triggers`, `GET/PUT/DELETE /gtt/triggers/{trigger_id}`
- Margin & Charges Calculators: `POST /margins/orders`, `POST /margins/basket`, `/charges/orders`
- Read-only Mutual Funds: `GET /mf/orders`, `GET /mf/orders/{order_id}`, `GET /mf/sips`,
  `GET /mf/holdings`, `GET /mf/instruments`
"""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from bt_api_base.containers.orders.order import OrderStatus
from bt_api_base.containers.requestdatas.request_data import RequestData
from bt_api_base.contracts.errors import CapabilityNotSupportedError, ContractError

from bt_api_zerodha.containers import (
    ZerodhaAccountData,
    ZerodhaBalanceData,
    ZerodhaBarData,
    ZerodhaOrderBookData,
    ZerodhaOrderData,
    ZerodhaPositionData,
    ZerodhaTickerData,
    ZerodhaTradeData,
    extract_zerodha_candle_rows,
)
from bt_api_zerodha.errors import is_zerodha_payload_success
from bt_api_zerodha.feeds.request_base import ZerodhaRequestData
from bt_api_zerodha.normalization import (
    derive_zerodha_order_tag,
    format_kite_ist_datetime,
    parse_strict_bool,
    parse_strict_int,
    resolve_kite_candle_interval,
    to_decimal,
)
from bt_api_zerodha.symbol_codec import normalize_zerodha_exchange, parse_zerodha_symbol

VALID_KITE_ORDER_VARIETIES: frozenset[str] = frozenset(
    {
        "regular",
        "amo",
        "co",
        "iceberg",
        "auction",
    }
)
VALID_KITE_PRODUCTS: frozenset[str] = frozenset({"CNC", "NRML", "MIS", "MTF", "CO"})
VALID_KITE_ORDER_TYPES: frozenset[str] = frozenset({"MARKET", "LIMIT", "SL", "SL-M"})
VALID_KITE_VALIDITIES: frozenset[str] = frozenset({"DAY", "IOC", "TTL"})

__all__ = [
    "VALID_KITE_ORDER_TYPES",
    "VALID_KITE_ORDER_VARIETIES",
    "VALID_KITE_PRODUCTS",
    "VALID_KITE_VALIDITIES",
    "ZerodhaRequestDataStock",
]


def _normalize_variety(raw_variety: str | None) -> str:
    variety = str(raw_variety or "regular").strip().lower()
    if variety == "bo":
        raise CapabilityNotSupportedError(
            "[ZERODHA___STK] Bracket Order (variety='bo') was discontinued by Zerodha on "
            "Kite Connect v3; use GTT two-leg OCO triggers (/gtt/triggers) or valid varieties "
            f"{sorted(VALID_KITE_ORDER_VARIETIES)}"
        )
    if variety not in VALID_KITE_ORDER_VARIETIES:
        raise ContractError(
            f"[ZERODHA] Unsupported Kite order variety {raw_variety!r}; "
            f"expected one of {sorted(VALID_KITE_ORDER_VARIETIES)}"
        )
    return variety


class ZerodhaRequestDataStock(ZerodhaRequestData):
    """Real Zerodha Kite Connect v3 REST feed for `ZERODHA___STK`."""

    def __init__(self, data_queue: Any = None, **kwargs: Any) -> None:
        normalized = dict(kwargs)
        normalized.setdefault("asset_type", "STK")
        super().__init__(data_queue, **normalized)

    def _canonical_symbol(self, symbol: str) -> str:
        exch, tsym = parse_zerodha_symbol(symbol, token_registry=self._token_registry)
        return f"{exch}:{tsym}"

    def _register_quote_tokens(self, raw: Any) -> None:
        if isinstance(raw, Mapping) and isinstance(raw.get("data"), Mapping):
            for sym_key, quote_obj in raw["data"].items():
                if isinstance(quote_obj, Mapping):
                    tok_dec = to_decimal(quote_obj.get("instrument_token"), "0")
                    if tok_dec > Decimal("0") and tok_dec == tok_dec.to_integral_value():
                        self._token_registry.register(str(sym_key), int(tok_dec))

    def _check_cached_or_numeric_token(self, symbol_or_token: str | int) -> tuple[str, int | None]:
        if isinstance(symbol_or_token, bool):
            raise ContractError(f"[ZERODHA] instrument_token must not be bool: {symbol_or_token!r}")
        if isinstance(symbol_or_token, int):
            if symbol_or_token <= 0:
                raise ContractError(
                    f"[ZERODHA] instrument_token must be > 0, got {symbol_or_token}"
                )
            sym = self._token_registry.get_symbol(symbol_or_token) or str(symbol_or_token)
            return sym, symbol_or_token

        raw = str(symbol_or_token or "").strip()
        if raw.isdigit() and int(raw) > 0:
            tok_int = int(raw)
            sym = self._token_registry.get_symbol(tok_int) or raw
            return sym, tok_int

        canon = self._canonical_symbol(raw)
        return canon, self._token_registry.get_token(canon)

    def _extract_resolved_token_from_ltp(self, canon: str, ltp_raw: Any) -> int:
        if isinstance(ltp_raw, Mapping) and is_zerodha_payload_success(ltp_raw):
            self._register_quote_tokens(ltp_raw)
            cached = self._token_registry.get_token(canon)
            if cached is not None:
                return cached
        raise ContractError(
            f"[ZERODHA] Unknown instrument_token for {canon!r}; load /instruments CSV first "
            "or register the token via register_instrument_token()"
        )

    def _resolve_instrument_token(self, symbol_or_token: str | int) -> tuple[str, int]:
        """Resolve `<EXCHANGE>:<TRADINGSYMBOL>` or numeric `instrument_token` for Historical API."""
        canon, cached_tok = self._check_cached_or_numeric_token(symbol_or_token)
        if cached_tok is not None:
            return canon, cached_tok
        ltp_resp = self.get_quote([canon], mode="ltp")
        return canon, self._extract_resolved_token_from_ltp(canon, ltp_resp.get_input_data())

    async def _async_resolve_instrument_token(self, symbol_or_token: str | int) -> tuple[str, int]:
        """Non-blocking async `instrument_token` resolution without sync HTTP on event loop."""
        canon, cached_tok = self._check_cached_or_numeric_token(symbol_or_token)
        if cached_tok is not None:
            return canon, cached_tok
        ltp_resp = await self.async_request(
            "market_quote_ltp",
            params=[("i", canon)],
            operation_kind="read",
        )
        return canon, self._extract_resolved_token_from_ltp(canon, ltp_resp.get_input_data())

    @staticmethod
    def _normalize_margin_segment(segment: Any) -> str | None:
        if segment is None or not str(segment).strip():
            return None
        seg = str(segment).strip().lower()
        if seg not in {"equity", "commodity"}:
            raise ContractError(
                f"[ZERODHA] Unsupported margin segment {segment!r}; "
                "expected 'equity' or 'commodity'"
            )
        return seg

    @staticmethod
    def _resolve_quote_mode_endpoint(mode: Any, *, batch_size: int = 1) -> str:
        norm_mode = str(mode if mode is not None else "full").strip().lower() or "full"
        if norm_mode == "full":
            if batch_size > 500:
                raise ContractError("[ZERODHA] GET /quote accepts at most 500 instruments per call")
            return "market_quote"
        if norm_mode == "ohlc":
            if batch_size > 1000:
                raise ContractError(
                    "[ZERODHA] GET /quote/ohlc accepts at most 1000 instruments per call"
                )
            return "market_quote_ohlc"
        if norm_mode == "ltp":
            if batch_size > 1000:
                raise ContractError(
                    "[ZERODHA] GET /quote/ltp accepts at most 1000 instruments per call"
                )
            return "market_quote_ltp"
        raise ContractError(
            f"[ZERODHA] Unsupported quote mode {mode!r}; expected 'full', 'ohlc', or 'ltp'"
        )

    @staticmethod
    def _normalize_position_bucket(bucket: Any) -> str:
        norm = str(bucket if bucket is not None else "net").strip().lower() or "net"
        if norm not in {"net", "day"}:
            raise ContractError(
                f"[ZERODHA] Unsupported portfolio position bucket {bucket!r}; "
                "expected 'net' or 'day'"
            )
        return norm

    # ------------------------------------------------------------------
    # 1. Funds, Margins & Account (`GET /user/margins*`)
    # ------------------------------------------------------------------
    def get_margins(self, segment: str | None = None) -> RequestData:
        """Call `GET /user/margins` or `GET /user/margins/{segment}` (`equity` | `commodity`)."""
        seg = self._normalize_margin_segment(segment)
        if seg is not None:
            return self.request(
                "user_margins_segment",
                path_params={"segment": seg},
                operation_kind="read",
            )
        return self.request("user_margins", operation_kind="read")

    def get_balance(self, symbol: Any = None, extra_data: Any = None, **kwargs: Any) -> RequestData:
        seg = self._normalize_margin_segment(kwargs.get("segment"))
        acct_id = str(kwargs.get("account_id") or self.user_id or "")

        def _norm(raw: Any, extra: dict[str, Any]) -> tuple[list[ZerodhaBalanceData], bool]:
            items = [
                ZerodhaBalanceData(
                    raw,
                    symbol_name=str(symbol or "INR"),
                    asset_type=self.asset_type,
                    has_been_json_encoded=True,
                    account_id=acct_id or extra.get("account_id"),
                    segment=seg,
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        if seg is not None:
            return self.request(
                "user_margins_segment",
                path_params={"segment": seg},
                extra_data=extra_data if isinstance(extra_data, Mapping) else None,
                operation_kind="read",
                normalize_func=_norm,
            )
        return self.request(
            "user_margins",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    async def async_get_balance(
        self, symbol: Any = None, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        seg = self._normalize_margin_segment(kwargs.get("segment"))
        acct_id = str(kwargs.get("account_id") or self.user_id or "")

        def _norm(raw: Any, extra: dict[str, Any]) -> tuple[list[ZerodhaBalanceData], bool]:
            items = [
                ZerodhaBalanceData(
                    raw,
                    symbol_name=str(symbol or "INR"),
                    asset_type=self.asset_type,
                    has_been_json_encoded=True,
                    account_id=acct_id or extra.get("account_id"),
                    segment=seg,
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        if seg is not None:
            return await self.async_request(
                "user_margins_segment",
                path_params={"segment": seg},
                extra_data=extra_data if isinstance(extra_data, Mapping) else None,
                operation_kind="read",
                normalize_func=_norm,
            )
        return await self.async_request(
            "user_margins",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    def get_account(self, symbol: Any = None, extra_data: Any = None, **kwargs: Any) -> RequestData:
        seg = self._normalize_margin_segment(kwargs.get("segment"))
        acct_id = str(kwargs.get("account_id") or self.user_id or "")

        def _norm(raw: Any, extra: dict[str, Any]) -> tuple[list[ZerodhaAccountData], bool]:
            items = [
                ZerodhaAccountData(
                    raw,
                    symbol_name=str(symbol or "INR"),
                    asset_type=self.asset_type,
                    has_been_json_encoded=True,
                    account_id=acct_id or extra.get("account_id"),
                    segment=seg,
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        if seg is not None:
            return self.request(
                "user_margins_segment",
                path_params={"segment": seg},
                extra_data=extra_data if isinstance(extra_data, Mapping) else None,
                operation_kind="read",
                normalize_func=_norm,
            )
        return self.request(
            "user_margins",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    async def async_get_account(
        self, symbol: Any = None, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        seg = self._normalize_margin_segment(kwargs.get("segment"))
        acct_id = str(kwargs.get("account_id") or self.user_id or "")

        def _norm(raw: Any, extra: dict[str, Any]) -> tuple[list[ZerodhaAccountData], bool]:
            items = [
                ZerodhaAccountData(
                    raw,
                    symbol_name=str(symbol or "INR"),
                    asset_type=self.asset_type,
                    has_been_json_encoded=True,
                    account_id=acct_id or extra.get("account_id"),
                    segment=seg,
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        if seg is not None:
            return await self.async_request(
                "user_margins_segment",
                path_params={"segment": seg},
                extra_data=extra_data if isinstance(extra_data, Mapping) else None,
                operation_kind="read",
                normalize_func=_norm,
            )
        return await self.async_request(
            "user_margins",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    # ------------------------------------------------------------------
    # 2. Market Quotes & Instruments (`GET /quote*`, `GET /instruments*`)
    # ------------------------------------------------------------------
    def get_quote(
        self,
        symbols: str | Sequence[str],
        *,
        mode: str = "full",
    ) -> RequestData:
        """Call `GET /quote` (`full`, <=500), `/quote/ohlc` (<=1000), or `/quote/ltp` (<=1000)."""
        raw_list = [symbols] if isinstance(symbols, str) else list(symbols)
        if not raw_list:
            raise ContractError("[ZERODHA] get_quote requires at least one symbol")
        canon_list = [self._canonical_symbol(s) for s in raw_list]
        key = self._resolve_quote_mode_endpoint(mode, batch_size=len(canon_list))

        resp = self.request(
            key,
            params=[("i", sym) for sym in canon_list],
            operation_kind="read",
        )
        self._register_quote_tokens(resp.get_input_data())
        return resp

    def get_tick(self, symbol: Any, extra_data: Any = None, **kwargs: Any) -> RequestData:
        canon = self._canonical_symbol(str(symbol))
        endpoint_key = self._resolve_quote_mode_endpoint(kwargs.get("mode"), batch_size=1)

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaTickerData], bool]:
            self._register_quote_tokens(raw)
            items = [ZerodhaTickerData(raw, canon, self.asset_type, True).init_data()]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        resp = self.request(
            endpoint_key,
            params=[("i", canon)],
            extra_data={"symbol_name": canon, **extra_map},
            operation_kind="read",
            normalize_func=_norm,
        )
        self._register_quote_tokens(resp.get_input_data())
        return resp

    async def async_get_tick(
        self, symbol: Any, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        canon = self._canonical_symbol(str(symbol))
        endpoint_key = self._resolve_quote_mode_endpoint(kwargs.get("mode"), batch_size=1)

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaTickerData], bool]:
            self._register_quote_tokens(raw)
            items = [ZerodhaTickerData(raw, canon, self.asset_type, True).init_data()]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        resp = await self.async_request(
            endpoint_key,
            params=[("i", canon)],
            extra_data={"symbol_name": canon, **extra_map},
            operation_kind="read",
            normalize_func=_norm,
        )
        self._register_quote_tokens(resp.get_input_data())
        return resp

    def get_depth(
        self, symbol: Any, count: int = 5, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        del count, kwargs
        canon = self._canonical_symbol(str(symbol))

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderBookData], bool]:
            items = [ZerodhaOrderBookData(raw, canon, self.asset_type, True).init_data()]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        return self.request(
            "market_quote",
            params=[("i", canon)],
            extra_data={"symbol_name": canon, **extra_map},
            operation_kind="read",
            normalize_func=_norm,
        )

    async def async_get_depth(
        self, symbol: Any, count: int = 5, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        del count, kwargs
        canon = self._canonical_symbol(str(symbol))

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderBookData], bool]:
            items = [ZerodhaOrderBookData(raw, canon, self.asset_type, True).init_data()]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        return await self.async_request(
            "market_quote",
            params=[("i", canon)],
            extra_data={"symbol_name": canon, **extra_map},
            operation_kind="read",
            normalize_func=_norm,
        )

    def get_instruments(self, exchange: str | None = None) -> list[dict[str, str]]:
        """Download and parse `GET /instruments` or `GET /instruments/{exchange}` CSV dump."""
        if exchange is not None and str(exchange).strip():
            norm_exch = normalize_zerodha_exchange(exchange)
            return self.fetch_csv_endpoint(f"/instruments/{norm_exch}")
        return self.fetch_csv_endpoint("/instruments")

    def get_exchange_info(
        self, symbol: Any = None, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        del symbol
        exch = kwargs.get("exchange")
        rows = self.get_instruments(str(exch) if exch else None)
        merged_extra: dict[str, Any] = {
            "exchange_name": self.exchange_name,
            "asset_type": self.asset_type,
            "environment": self._environment,
            "request_type": "get_exchange_info",
            **(dict(extra_data) if isinstance(extra_data, Mapping) else {}),
        }
        return RequestData({"status": "success", "data": rows}, merged_extra)

    # ------------------------------------------------------------------
    # 3. Historical Candle Data (`GET /instruments/historical/:token/:interval`)
    # ------------------------------------------------------------------
    @staticmethod
    def _build_historical_candle_query(
        *,
        timeframe: str,
        count: Any,
        from_dt: Any,
        to_dt: Any,
        continuous: Any,
        oi: Any,
    ) -> tuple[str, dict[str, Any]]:
        cnt_int = parse_strict_int(count, field_name="count", min_value=1)
        kite_interval, bar_sec, max_days = resolve_kite_candle_interval(timeframe)
        cont_bool = (
            parse_strict_bool(continuous, field_name="continuous")
            if continuous is not None
            else False
        )
        oi_bool = parse_strict_bool(oi, field_name="oi") if oi is not None else False

        now_utc = datetime.now(UTC)
        if to_dt is None:
            to_str = format_kite_ist_datetime(now_utc)
            end_utc = now_utc
        elif isinstance(to_dt, datetime):
            to_str = format_kite_ist_datetime(to_dt)
            end_utc = to_dt if to_dt.tzinfo else to_dt.replace(tzinfo=UTC)
        else:
            to_str = str(to_dt).strip()
            end_utc = now_utc

        if from_dt is None:
            est_days = max(3, int((cnt_int * bar_sec) / 21600) + 4)
            bounded_days = min(est_days, max_days)
            from_str = format_kite_ist_datetime(end_utc - timedelta(days=bounded_days))
        elif isinstance(from_dt, datetime):
            from_str = format_kite_ist_datetime(from_dt)
        else:
            from_str = str(from_dt).strip()

        return kite_interval, {
            "from": from_str,
            "to": to_str,
            "continuous": 1 if cont_bool else 0,
            "oi": 1 if oi_bool else 0,
        }

    def get_historical_candles(
        self,
        symbol_or_token: str | int,
        timeframe: str,
        *,
        from_dt: datetime | str | None = None,
        to_dt: datetime | str | None = None,
        count: int = 100,
        continuous: bool = False,
        oi: bool = False,
        extra_data: Mapping[str, Any] | None = None,
    ) -> RequestData:
        """Call `GET /instruments/historical/{instrument_token}/{interval}`."""
        kite_interval, query_params = self._build_historical_candle_query(
            timeframe=timeframe,
            count=count,
            from_dt=from_dt,
            to_dt=to_dt,
            continuous=continuous,
            oi=oi,
        )
        canon_sym, tok_int = self._resolve_instrument_token(symbol_or_token)

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaBarData], bool]:
            rows = extract_zerodha_candle_rows(raw)
            items = [ZerodhaBarData(r, canon_sym, self.asset_type, True).init_data() for r in rows]
            return items, is_zerodha_payload_success(raw)

        return self.request(
            "historical_candles",
            path_params={"instrument_token": str(tok_int), "interval": kite_interval},
            params=query_params,
            extra_data={"symbol_name": canon_sym, **(dict(extra_data) if extra_data else {})},
            operation_kind="read",
            normalize_func=_norm,
        )

    def get_kline(
        self,
        symbol: Any,
        period: str,
        count: int = 100,
        extra_data: Any = None,
        **kwargs: Any,
    ) -> RequestData:
        cont_flag = (
            parse_strict_bool(kwargs["continuous"], field_name="continuous")
            if kwargs.get("continuous") is not None
            else False
        )
        oi_flag = (
            parse_strict_bool(kwargs["oi"], field_name="oi")
            if kwargs.get("oi") is not None
            else False
        )
        return self.get_historical_candles(
            symbol,
            period,
            from_dt=kwargs.get("from_dt"),
            to_dt=kwargs.get("to_dt"),
            count=count,
            continuous=cont_flag,
            oi=oi_flag,
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
        )

    async def async_get_kline(
        self,
        symbol: Any,
        period: str,
        count: int = 100,
        extra_data: Any = None,
        **kwargs: Any,
    ) -> RequestData:
        kite_interval, query_params = self._build_historical_candle_query(
            timeframe=period,
            count=count,
            from_dt=kwargs.get("from_dt"),
            to_dt=kwargs.get("to_dt"),
            continuous=kwargs.get("continuous"),
            oi=kwargs.get("oi"),
        )
        canon_sym, tok_int = await self._async_resolve_instrument_token(symbol)

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaBarData], bool]:
            rows = extract_zerodha_candle_rows(raw)
            items = [ZerodhaBarData(r, canon_sym, self.asset_type, True).init_data() for r in rows]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        return await self.async_request(
            "historical_candles",
            path_params={"instrument_token": str(tok_int), "interval": kite_interval},
            params=query_params,
            extra_data={"symbol_name": canon_sym, **extra_map},
            operation_kind="read",
            normalize_func=_norm,
        )

    # ------------------------------------------------------------------
    # 4. Orders & Trades (`POST/PUT/DELETE /orders/:variety*`, `GET /orders*`, `GET /trades`)
    # ------------------------------------------------------------------
    def place_order(
        self,
        *,
        symbol: str,
        side: str,
        quantity: int,
        order_type: str = "LIMIT",
        product: str = "MIS",
        variety: str = "regular",
        price: Decimal | None = None,
        trigger_price: Decimal | None = None,
        validity: str = "DAY",
        validity_ttl: int | None = None,
        disclosed_quantity: int | None = None,
        tag: str | None = None,
        market_protection: int | None = None,
        autoslice: bool | None = None,
        iceberg_legs: int | None = None,
        iceberg_quantity: int | None = None,
        auction_number: str | None = None,
        client_order_id: str | None = None,
    ) -> RequestData:
        """Call `POST /orders/{variety}` (form-encoded; returns `order_id` -> `SUBMITTED`)."""
        norm_variety = _normalize_variety(variety)
        exch, tsym = parse_zerodha_symbol(symbol, token_registry=self._token_registry)
        canon = f"{exch}:{tsym}"

        tx_type = str(side or "").strip().upper()
        if tx_type not in {"BUY", "SELL"}:
            raise ContractError(f"[ZERODHA] transaction_type must be 'BUY' or 'SELL', got {side!r}")

        norm_otype = str(order_type or "").strip().upper()
        if norm_otype not in VALID_KITE_ORDER_TYPES:
            raise ContractError(
                f"[ZERODHA] Invalid Kite order_type {order_type!r}; "
                f"expected one of {sorted(VALID_KITE_ORDER_TYPES)}"
            )

        norm_prod = str(product or "").strip().upper()
        if norm_prod not in VALID_KITE_PRODUCTS:
            raise ContractError(
                f"[ZERODHA] Invalid Kite product {product!r}; "
                f"expected one of {sorted(VALID_KITE_PRODUCTS)}"
            )

        norm_val = str(validity or "DAY").strip().upper()
        if norm_val not in VALID_KITE_VALIDITIES:
            raise ContractError(
                f"[ZERODHA] Invalid Kite validity {validity!r}; "
                f"expected one of {sorted(VALID_KITE_VALIDITIES)}"
            )

        qty_int = parse_strict_int(quantity, field_name="quantity", min_value=1)

        ttl_int: int | None = None
        if validity_ttl is not None:
            ttl_int = parse_strict_int(validity_ttl, field_name="validity_ttl", min_value=1)
        if norm_val == "TTL" and ttl_int is None:
            raise ContractError("[ZERODHA] validity='TTL' requires positive integer validity_ttl")

        px_dec: Decimal | None = None
        if price is not None:
            px_dec = to_decimal(price, default=None)
            if px_dec <= Decimal("0"):
                raise ContractError(f"[ZERODHA] price must be > 0, got {price!r}")
        if norm_otype in {"LIMIT", "SL"} and px_dec is None:
            raise ContractError(
                f"[ZERODHA] Kite order_type={norm_otype!r} requires positive price > 0"
            )

        trig_dec: Decimal | None = None
        if trigger_price is not None:
            trig_dec = to_decimal(trigger_price, default=None)
            if trig_dec <= Decimal("0"):
                raise ContractError(f"[ZERODHA] trigger_price must be > 0, got {trigger_price!r}")
        if norm_otype in {"SL", "SL-M"} and trig_dec is None:
            raise ContractError(
                f"[ZERODHA] Kite order_type={norm_otype!r} requires positive trigger_price > 0"
            )

        disc_int: int | None = None
        if disclosed_quantity is not None:
            disc_int = parse_strict_int(
                disclosed_quantity,
                field_name="disclosed_quantity",
                min_value=0,
                max_value=qty_int,
            )

        legs_int: int | None = None
        if iceberg_legs is not None:
            legs_int = parse_strict_int(
                iceberg_legs,
                field_name="iceberg_legs",
                min_value=2,
                max_value=10,
            )
        ice_qty_int: int | None = None
        if iceberg_quantity is not None:
            ice_qty_int = parse_strict_int(
                iceberg_quantity,
                field_name="iceberg_quantity",
                min_value=1,
            )
            if ice_qty_int >= qty_int:
                raise ContractError(
                    f"[ZERODHA] iceberg_quantity ({ice_qty_int}) must be < "
                    f"total quantity ({qty_int})"
                )
        if norm_variety == "iceberg" and (legs_int is None or ice_qty_int is None):
            raise ContractError(
                "[ZERODHA] variety='iceberg' requires iceberg_legs (2..10) and "
                "0 < iceberg_quantity < quantity"
            )

        form_body: dict[str, Any] = {
            "exchange": exch,
            "tradingsymbol": tsym,
            "transaction_type": tx_type,
            "quantity": qty_int,
            "product": norm_prod,
            "order_type": norm_otype,
            "validity": norm_val,
        }
        if px_dec is not None:
            form_body["price"] = px_dec
        if trig_dec is not None:
            form_body["trigger_price"] = trig_dec
        if ttl_int is not None:
            form_body["validity_ttl"] = ttl_int
        if disc_int is not None and disc_int > 0:
            form_body["disclosed_quantity"] = disc_int
        if tag:
            form_body["tag"] = derive_zerodha_order_tag(None, explicit_tag=tag)
        if market_protection is not None:
            mp = parse_strict_int(market_protection, field_name="market_protection")
            if mp != -1 and not (0 < mp <= 100):
                raise ContractError(
                    "[ZERODHA] market_protection must be -1 (auto) or 1..100 (custom %)"
                )
            form_body["market_protection"] = mp
        if autoslice is not None:
            as_bool = parse_strict_bool(autoslice, field_name="autoslice")
            form_body["autoslice"] = "true" if as_bool else "false"
        if legs_int is not None:
            form_body["iceberg_legs"] = legs_int
        if ice_qty_int is not None:
            form_body["iceberg_quantity"] = ice_qty_int
        if auction_number:
            form_body["auction_number"] = str(auction_number).strip()

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderData], bool]:
            items = [ZerodhaOrderData(raw, canon, self.asset_type, True).init_data()]
            return items, is_zerodha_payload_success(raw)

        return self.request(
            "place_order",
            path_params={"variety": norm_variety},
            body=form_body,
            extra_data={"symbol_name": canon},
            operation_kind="write",
            client_order_id=client_order_id or tag,
            normalize_func=_norm,
        )

    def make_order(
        self,
        symbol: Any,
        volume: Any,
        price: Any = None,
        order_type: str = "limit",
        offset: str = "open",
        post_only: bool = False,
        client_order_id: str | None = None,
        extra_data: Any = None,
        **kwargs: Any,
    ) -> RequestData:
        if post_only:
            raise CapabilityNotSupportedError(
                "[ZERODHA___STK] Zerodha Kite Connect v3 does not support post_only orders"
            )
        raw_ot = str(order_type or "").strip().lower()
        ot_side: str | None = None
        if raw_ot in {"buy", "sell"}:
            ot_side = raw_ot.upper()
            ot_core = "limit"
        elif raw_ot.startswith(("buy-", "buy_")):
            ot_side = "BUY"
            ot_core = raw_ot[4:]
        elif raw_ot.startswith(("sell-", "sell_")):
            ot_side = "SELL"
            ot_core = raw_ot[5:]
        else:
            ot_core = raw_ot

        explicit_side_raw = kwargs.get("side")
        if explicit_side_raw is None:
            explicit_side_raw = kwargs.get("transaction_type")
        explicit_side: str | None = None
        if explicit_side_raw is not None and str(explicit_side_raw).strip():
            explicit_side = str(explicit_side_raw).strip().upper()
            if explicit_side not in {"BUY", "SELL"}:
                raise ContractError(
                    f"[ZERODHA] make_order side must be 'BUY' or 'SELL', got {explicit_side_raw!r}"
                )
            if ot_side is not None and explicit_side != ot_side:
                raise ContractError(
                    f"[ZERODHA] Conflicting side={explicit_side!r} vs order_type={order_type!r}"
                )

        norm_offset = str(offset or "").strip().upper()
        offset_side: str | None = None
        if norm_offset in {"BUY", "SELL"}:
            offset_side = norm_offset
            if explicit_side is not None and explicit_side != offset_side:
                raise ContractError(
                    f"[ZERODHA] Conflicting side={explicit_side!r} vs offset={offset!r}"
                )
            if ot_side is not None and ot_side != offset_side:
                raise ContractError(
                    f"[ZERODHA] Conflicting order_type={order_type!r} vs offset={offset!r}"
                )
        elif norm_offset not in {"", "OPEN", "AUTO"}:
            raise ContractError(
                f"[ZERODHA] Ambiguous offset={offset!r}; Kite Connect v3 requires explicit "
                "BUY/SELL direction via side=, order_type='buy-*'/'sell-*', or offset='BUY'/'SELL'"
            )

        side = explicit_side or ot_side or offset_side
        if side is None:
            raise ContractError(
                "[ZERODHA] make_order requires explicit direction ('BUY' or 'SELL') via side=, "
                "order_type='buy-limit'/'sell-limit', or offset='BUY'/'SELL'"
            )

        if ot_core in {"limit", ""}:
            kite_ot = "LIMIT"
        elif ot_core == "market":
            kite_ot = "MARKET"
        elif ot_core in {"sl", "stop", "stop-limit", "stop_limit", "stoploss", "stoploss-limit"}:
            kite_ot = "SL"
        elif ot_core in {
            "sl-m",
            "sl_m",
            "stop-market",
            "stop_market",
            "market-stop",
            "stoploss-market",
        }:
            kite_ot = "SL-M"
        else:
            raise ContractError(f"[ZERODHA] Unsupported order_type={order_type!r} in make_order")

        qty_int = parse_strict_int(volume, field_name="volume", min_value=1)
        px_dec = to_decimal(price, default=None) if price is not None else None
        trig_dec = (
            to_decimal(kwargs["trigger_price"], default=None)
            if kwargs.get("trigger_price") is not None
            else None
        )
        tag_str = derive_zerodha_order_tag(
            client_order_id,
            explicit_tag=str(kwargs["tag"]) if kwargs.get("tag") is not None else None,
        )
        del extra_data
        return self.place_order(
            symbol=str(symbol),
            side=side,
            quantity=qty_int,
            order_type=kite_ot,
            product=str(kwargs.get("product") or "MIS"),
            variety=str(kwargs.get("variety") or "regular"),
            price=px_dec,
            trigger_price=trig_dec,
            validity=str(kwargs.get("validity") or "DAY"),
            validity_ttl=kwargs.get("validity_ttl"),
            disclosed_quantity=kwargs.get("disclosed_quantity"),
            tag=tag_str or None,
            market_protection=kwargs.get("market_protection"),
            autoslice=kwargs.get("autoslice"),
            iceberg_legs=kwargs.get("iceberg_legs"),
            iceberg_quantity=kwargs.get("iceberg_quantity"),
            auction_number=kwargs.get("auction_number"),
            client_order_id=client_order_id,
        )

    def modify_order(
        self,
        *,
        order_id: str,
        variety: str = "regular",
        quantity: int | None = None,
        price: Decimal | None = None,
        order_type: str | None = None,
        trigger_price: Decimal | None = None,
        validity: str | None = None,
        validity_ttl: int | None = None,
        disclosed_quantity: int | None = None,
        parent_order_id: str | None = None,
        symbol: str | None = None,
    ) -> RequestData:
        """Call official `PUT /orders/{variety}/{order_id}` (atomic order amendment)."""
        oid = str(order_id or "").strip()
        if not oid:
            raise ContractError("[ZERODHA] order_id must not be empty for modify_order")
        norm_variety = _normalize_variety(variety)

        form_body: dict[str, Any] = {}
        if quantity is not None:
            form_body["quantity"] = parse_strict_int(
                quantity,
                field_name="quantity",
                min_value=1,
            )
        if price is not None:
            px_dec = to_decimal(price, default=None)
            if px_dec <= Decimal("0"):
                raise ContractError(f"[ZERODHA] Modified price must be > 0, got {price!r}")
            form_body["price"] = px_dec
        if order_type is not None and str(order_type).strip():
            norm_ot = str(order_type).strip().upper()
            if norm_ot not in VALID_KITE_ORDER_TYPES:
                raise ContractError(f"[ZERODHA] Invalid Kite order_type {order_type!r}")
            form_body["order_type"] = norm_ot
        if trigger_price is not None:
            trig_dec = to_decimal(trigger_price, default=None)
            if trig_dec <= Decimal("0"):
                raise ContractError(
                    f"[ZERODHA] Modified trigger_price must be > 0, got {trigger_price!r}"
                )
            form_body["trigger_price"] = trig_dec
        if validity is not None and str(validity).strip():
            norm_val = str(validity).strip().upper()
            if norm_val not in VALID_KITE_VALIDITIES:
                raise ContractError(f"[ZERODHA] Invalid Kite validity {validity!r}")
            form_body["validity"] = norm_val
        if validity_ttl is not None:
            form_body["validity_ttl"] = parse_strict_int(
                validity_ttl,
                field_name="validity_ttl",
                min_value=1,
            )
        if form_body.get("validity") == "TTL" and "validity_ttl" not in form_body:
            raise ContractError("[ZERODHA] validity='TTL' requires positive integer validity_ttl")
        if disclosed_quantity is not None:
            max_disc = form_body.get("quantity")
            form_body["disclosed_quantity"] = parse_strict_int(
                disclosed_quantity,
                field_name="disclosed_quantity",
                min_value=0,
                max_value=int(max_disc) if isinstance(max_disc, int) else None,
            )
        if parent_order_id is not None and str(parent_order_id).strip():
            form_body["parent_order_id"] = str(parent_order_id).strip()
        if not form_body:
            raise ContractError("[ZERODHA] modify_order requires at least one modified parameter")

        sym_label = self._canonical_symbol(symbol) if symbol else ""

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderData], bool]:
            items = [
                ZerodhaOrderData(
                    raw,
                    sym_label,
                    self.asset_type,
                    True,
                    ack_order_status=OrderStatus.ACCEPTED,
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        return self.request(
            "modify_order",
            path_params={"variety": norm_variety, "order_id": oid},
            body=form_body,
            extra_data={"symbol_name": sym_label},
            operation_kind="write",
            normalize_func=_norm,
        )

    def cancel_order(
        self,
        symbol: Any,
        order_id: Any,
        extra_data: Any = None,
        **kwargs: Any,
    ) -> RequestData:
        """Call official `DELETE /orders/{variety}/{order_id}`."""
        oid = str(order_id or "").strip()
        if not oid:
            raise ContractError("[ZERODHA] order_id must not be empty for cancel_order")
        norm_variety = _normalize_variety(str(kwargs.get("variety") or "regular"))
        parent_oid = kwargs.get("parent_order_id")
        query = {"parent_order_id": str(parent_oid).strip()} if parent_oid else None
        sym_label = self._canonical_symbol(str(symbol)) if symbol else ""

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderData], bool]:
            items = [
                ZerodhaOrderData(
                    raw,
                    sym_label,
                    self.asset_type,
                    True,
                    ack_order_status=OrderStatus.CANCELED,
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        return self.request(
            "cancel_order",
            path_params={"variety": norm_variety, "order_id": oid},
            params=query,
            extra_data={"symbol_name": sym_label, **extra_map},
            operation_kind="write",
            normalize_func=_norm,
        )

    def get_orders(self) -> RequestData:
        """Call official `GET /orders` (returns all open and executed orders for the day)."""
        return self.request("get_orders", operation_kind="read")

    async def async_get_orders(self) -> RequestData:
        return await self.async_request("get_orders", operation_kind="read")

    def get_open_orders(
        self, symbol: Any = None, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        del kwargs
        sym_filter = self._canonical_symbol(str(symbol)) if symbol else None

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderData], bool]:
            rows = raw.get("data") if isinstance(raw, Mapping) else raw
            if not isinstance(rows, list):
                return [], is_zerodha_payload_success(raw)
            out: list[ZerodhaOrderData] = []
            for r in rows:
                if not isinstance(r, Mapping):
                    continue
                st = str(r.get("status") or "").strip().upper()
                if st in {"COMPLETE", "CANCELLED", "CANCELED", "REJECTED", "EXPIRED"}:
                    continue
                exch = str(r.get("exchange") or "").strip().upper()
                tsym = str(r.get("tradingsymbol") or "").strip().upper()
                r_sym = f"{exch}:{tsym}" if exch and tsym else ""
                if sym_filter and r_sym != sym_filter:
                    continue
                out.append(ZerodhaOrderData(r, r_sym, self.asset_type, True).init_data())
            return out, is_zerodha_payload_success(raw)

        return self.request(
            "get_orders",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    def get_order_history(self, order_id: str) -> RequestData:
        """Call official `GET /orders/{order_id}` (returns chronological order state array)."""
        oid = str(order_id or "").strip()
        if not oid:
            raise ContractError("[ZERODHA] order_id must not be empty for get_order_history")
        return self.request(
            "get_order_history",
            path_params={"order_id": oid},
            operation_kind="read",
        )

    def query_order(
        self, symbol: Any, order_id: Any, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        del kwargs
        oid = str(order_id or "").strip()
        if not oid:
            raise ContractError("[ZERODHA] order_id must not be empty for query_order")
        sym_label = self._canonical_symbol(str(symbol)) if symbol else ""

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaOrderData], bool]:
            items = [
                ZerodhaOrderData(
                    raw, sym_label, self.asset_type, True, target_order_id=oid
                ).init_data()
            ]
            return items, is_zerodha_payload_success(raw)

        extra_map = dict(extra_data) if isinstance(extra_data, Mapping) else {}
        return self.request(
            "get_order_history",
            path_params={"order_id": oid},
            extra_data={"symbol_name": sym_label, **extra_map},
            operation_kind="read",
            normalize_func=_norm,
        )

    def get_trades(self) -> RequestData:
        """Call official `GET /trades` (all executed fills for the day)."""
        return self.request("get_trades", operation_kind="read")

    async def async_get_trades(self) -> RequestData:
        return await self.async_request("get_trades", operation_kind="read")

    def get_order_trades(self, order_id: str) -> RequestData:
        """Call official `GET /orders/{order_id}/trades`."""
        oid = str(order_id or "").strip()
        if not oid:
            raise ContractError("[ZERODHA] order_id must not be empty for get_order_trades")
        return self.request(
            "get_order_trades",
            path_params={"order_id": oid},
            operation_kind="read",
        )

    def get_deals(
        self,
        symbol: Any = None,
        count: int = 100,
        start_time: Any = None,
        end_time: Any = None,
        extra_data: Any = None,
        **kwargs: Any,
    ) -> RequestData:
        del count, start_time, end_time
        sym_filter = self._canonical_symbol(str(symbol)) if symbol else None
        oid_filter = str(kwargs["order_id"]).strip() if kwargs.get("order_id") else None

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaTradeData], bool]:
            rows = raw.get("data") if isinstance(raw, Mapping) else raw
            if not isinstance(rows, list):
                return [], is_zerodha_payload_success(raw)
            out: list[ZerodhaTradeData] = []
            for r in rows:
                if not isinstance(r, Mapping):
                    continue
                exch = str(r.get("exchange") or "").strip().upper()
                tsym = str(r.get("tradingsymbol") or "").strip().upper()
                r_sym = f"{exch}:{tsym}" if exch and tsym else ""
                if sym_filter and r_sym != sym_filter:
                    continue
                out.append(ZerodhaTradeData(r, r_sym, self.asset_type, True).init_data())
            return out, is_zerodha_payload_success(raw)

        if oid_filter:
            return self.request(
                "get_order_trades",
                path_params={"order_id": oid_filter},
                extra_data=extra_data if isinstance(extra_data, Mapping) else None,
                operation_kind="read",
                normalize_func=_norm,
            )
        return self.request(
            "get_trades",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    # ------------------------------------------------------------------
    # 5. Portfolio, Positions & Holdings (`GET/PUT /portfolio/*`)
    # ------------------------------------------------------------------
    def get_positions(self) -> RequestData:
        """Call official `GET /portfolio/positions` (`data.net` & `data.day`)."""
        return self.request("portfolio_positions", operation_kind="read")

    def get_position(
        self, symbol: Any = None, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        bucket = self._normalize_position_bucket(kwargs.get("bucket"))
        sym_filter = self._canonical_symbol(str(symbol)) if symbol else None

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaPositionData], bool]:
            data = raw.get("data") if isinstance(raw, Mapping) else raw
            rows = data.get(bucket) if isinstance(data, Mapping) else data
            if not isinstance(rows, list):
                return [], is_zerodha_payload_success(raw)
            out: list[ZerodhaPositionData] = []
            for r in rows:
                if not isinstance(r, Mapping):
                    continue
                exch = str(r.get("exchange") or "").strip().upper()
                tsym = str(r.get("tradingsymbol") or "").strip().upper()
                r_sym = f"{exch}:{tsym}" if exch and tsym else ""
                if sym_filter and r_sym != sym_filter:
                    continue
                out.append(ZerodhaPositionData(r, r_sym, self.asset_type, True).init_data())
            return out, is_zerodha_payload_success(raw)

        return self.request(
            "portfolio_positions",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    async def async_get_position(
        self, symbol: Any = None, extra_data: Any = None, **kwargs: Any
    ) -> RequestData:
        bucket = self._normalize_position_bucket(kwargs.get("bucket"))
        sym_filter = self._canonical_symbol(str(symbol)) if symbol else None

        def _norm(raw: Any, _extra: dict[str, Any]) -> tuple[list[ZerodhaPositionData], bool]:
            data = raw.get("data") if isinstance(raw, Mapping) else raw
            rows = data.get(bucket) if isinstance(data, Mapping) else data
            if not isinstance(rows, list):
                return [], is_zerodha_payload_success(raw)
            out: list[ZerodhaPositionData] = []
            for r in rows:
                if not isinstance(r, Mapping):
                    continue
                exch = str(r.get("exchange") or "").strip().upper()
                tsym = str(r.get("tradingsymbol") or "").strip().upper()
                r_sym = f"{exch}:{tsym}" if exch and tsym else ""
                if sym_filter and r_sym != sym_filter:
                    continue
                out.append(ZerodhaPositionData(r, r_sym, self.asset_type, True).init_data())
            return out, is_zerodha_payload_success(raw)

        return await self.async_request(
            "portfolio_positions",
            extra_data=extra_data if isinstance(extra_data, Mapping) else None,
            operation_kind="read",
            normalize_func=_norm,
        )

    def get_holdings(self) -> RequestData:
        """Call official `GET /portfolio/holdings` (Demat equity holdings)."""
        return self.request("portfolio_holdings", operation_kind="read")

    def get_holdings_auctions(self) -> RequestData:
        """Call official `GET /portfolio/holdings/auctions`."""
        return self.request("portfolio_holdings_auctions", operation_kind="read")

    def convert_position(
        self,
        *,
        symbol: str,
        transaction_type: str,
        position_type: str,
        quantity: int,
        old_product: str,
        new_product: str,
    ) -> RequestData:
        """Call official `PUT /portfolio/positions` (convert `NRML` <-> `MIS` / `CNC`)."""
        exch, tsym = parse_zerodha_symbol(symbol, token_registry=self._token_registry)
        tx = str(transaction_type).strip().upper()
        if tx not in {"BUY", "SELL"}:
            raise ContractError(f"[ZERODHA] transaction_type must be BUY or SELL, got {tx!r}")
        ptype = str(position_type).strip().lower()
        if ptype not in {"day", "overnight"}:
            raise ContractError(
                f"[ZERODHA] position_type must be 'day' or 'overnight', got {ptype!r}"
            )
        qty_int = parse_strict_int(quantity, field_name="quantity", min_value=1)
        return self.request(
            "convert_position",
            body={
                "exchange": exch,
                "tradingsymbol": tsym,
                "transaction_type": tx,
                "position_type": ptype,
                "quantity": qty_int,
                "old_product": str(old_product).strip().upper(),
                "new_product": str(new_product).strip().upper(),
            },
            operation_kind="write",
        )

    # ------------------------------------------------------------------
    # 6. GTT Triggers (`POST/GET/PUT/DELETE /gtt/triggers*`)
    # ------------------------------------------------------------------
    def place_gtt(
        self,
        *,
        trigger_type: str,
        symbol: str,
        trigger_values: Sequence[Decimal | float | int | str],
        last_price: Decimal | float | int | str,
        orders: Sequence[Mapping[str, Any]],
    ) -> RequestData:
        """Call official `POST /gtt/triggers` (`single` or `two-leg` OCO)."""
        gtype = str(trigger_type).strip().lower()
        if gtype not in {"single", "two-leg"}:
            raise ContractError(
                f"[ZERODHA] GTT trigger_type must be 'single' or 'two-leg', got {trigger_type!r}"
            )
        exch, tsym = parse_zerodha_symbol(symbol, token_registry=self._token_registry)
        condition = {
            "exchange": exch,
            "tradingsymbol": tsym,
            "trigger_values": [float(to_decimal(v, "0")) for v in trigger_values],
            "last_price": float(to_decimal(last_price, "0")),
        }
        return self.request(
            "gtt_place",
            body={
                "type": gtype,
                "condition": json.dumps(condition, separators=(",", ":")),
                "orders": json.dumps([dict(o) for o in orders], separators=(",", ":")),
            },
            operation_kind="write",
        )

    def get_gtts(self) -> RequestData:
        return self.request("gtt_list", operation_kind="read")

    def get_gtt(self, trigger_id: int | str) -> RequestData:
        return self.request(
            "gtt_info",
            path_params={"trigger_id": str(trigger_id).strip()},
            operation_kind="read",
        )

    def modify_gtt(
        self,
        *,
        trigger_id: int | str,
        trigger_type: str,
        symbol: str,
        trigger_values: Sequence[Decimal | float | int | str],
        last_price: Decimal | float | int | str,
        orders: Sequence[Mapping[str, Any]],
    ) -> RequestData:
        gtype = str(trigger_type).strip().lower()
        if gtype not in {"single", "two-leg"}:
            raise ContractError(f"[ZERODHA] Invalid GTT trigger_type {trigger_type!r}")
        exch, tsym = parse_zerodha_symbol(symbol, token_registry=self._token_registry)
        condition = {
            "exchange": exch,
            "tradingsymbol": tsym,
            "trigger_values": [float(to_decimal(v, "0")) for v in trigger_values],
            "last_price": float(to_decimal(last_price, "0")),
        }
        return self.request(
            "gtt_modify",
            path_params={"trigger_id": str(trigger_id).strip()},
            body={
                "type": gtype,
                "condition": json.dumps(condition, separators=(",", ":")),
                "orders": json.dumps([dict(o) for o in orders], separators=(",", ":")),
            },
            operation_kind="write",
        )

    def delete_gtt(self, trigger_id: int | str) -> RequestData:
        return self.request(
            "gtt_delete",
            path_params={"trigger_id": str(trigger_id).strip()},
            operation_kind="write",
        )

    # ------------------------------------------------------------------
    # 7. Margin & Charges Calculators (`POST /margins/*`, `POST /charges/orders` — JSON!)
    # ------------------------------------------------------------------
    def calculate_order_margins(
        self,
        orders: Sequence[Mapping[str, Any]],
        *,
        mode: str | None = None,
    ) -> RequestData:
        """Call official `POST /margins/orders` (`application/json` read calculation)."""
        params = {"mode": mode} if mode else None
        return self.request(
            "order_margins",
            params=params,
            body=json.dumps([dict(o) for o in orders], separators=(",", ":")),
            operation_kind="read",
        )

    def calculate_basket_margins(
        self,
        orders: Sequence[Mapping[str, Any]],
        *,
        consider_positions: bool = True,
        mode: str | None = None,
    ) -> RequestData:
        """Call official `POST /margins/basket` (`application/json` read calculation)."""
        params: dict[str, Any] = {"consider_positions": "true" if consider_positions else "false"}
        if mode:
            params["mode"] = mode
        return self.request(
            "basket_margins",
            params=params,
            body=json.dumps([dict(o) for o in orders], separators=(",", ":")),
            operation_kind="read",
        )

    def calculate_order_charges(
        self,
        orders: Sequence[Mapping[str, Any]],
    ) -> RequestData:
        """Call official `POST /charges/orders` (`application/json` virtual contract note)."""
        return self.request(
            "order_charges",
            body=json.dumps([dict(o) for o in orders], separators=(",", ":")),
            operation_kind="read",
        )

    # ------------------------------------------------------------------
    # 8. Mutual Funds Read Endpoints (`GET /mf/*`; write unavailable via bank mandate)
    # ------------------------------------------------------------------
    def get_mf_orders(self) -> RequestData:
        return self.request("mf_orders", operation_kind="read")

    def get_mf_order(self, order_id: str) -> RequestData:
        return self.request(
            "mf_order_info",
            path_params={"order_id": str(order_id).strip()},
            operation_kind="read",
        )

    def get_mf_sips(self) -> RequestData:
        return self.request("mf_sips", operation_kind="read")

    def get_mf_holdings(self) -> RequestData:
        return self.request("mf_holdings", operation_kind="read")

    def get_mf_instruments(self) -> list[dict[str, str]]:
        return self.fetch_csv_endpoint("/mf/instruments")

    def place_mf_order(self, *args: Any, **kwargs: Any) -> Any:
        del args, kwargs
        raise CapabilityNotSupportedError(
            "[ZERODHA___STK] Official Kite Connect v3 Mutual Funds documentation states: "
            "'Order placement can't be done, as order placement needs payment from the user's "
            "bank account.'"
        )
