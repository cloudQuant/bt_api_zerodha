"""Frozen-safe Zerodha Kite Connect v3 Ticker container.

Supports all four official Kite Connect v3 quote sources:
1. `GET /quote?i=NSE:INFY` (`data["NSE:INFY"]` with `instrument_token`, `timestamp`,
   `last_trade_time`, `last_price`, `last_quantity`, `volume`, `average_price`, `oi`,
   `ohlc.{open,high,low,close}`, and 5-level `depth.{buy,sell}` in INR Rupees).
2. `GET /quote/ohlc?i=NSE:INFY` (`data["NSE:INFY"]` with `instrument_token`, `last_price`, `ohlc`).
3. `GET /quote/ltp?i=NSE:INFY` (`data["NSE:INFY"]` with `instrument_token`, `last_price`).
4. WebSocket (`wss://ws.kite.trade`) decoded binary packets (`ws_raw_scaled=True`: integer values
   divided by `100` paise, `1e4` for `BCD`/`NCO`, or `1e7` for `CDS`).
"""

from __future__ import annotations

import json
import time
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from bt_api_base._compat import Self
from bt_api_base.containers.tickers.ticker import TickerData

from bt_api_zerodha.containers._helpers import (
    decode_zerodha_json,
    opt_decimal_float,
    opt_ws_scaled_float,
    parse_epoch_seconds,
    snapshot_payload,
)
from bt_api_zerodha.normalization import to_decimal, ws_scaled_int_to_inr
from bt_api_zerodha.symbol_codec import exchange_from_instrument_token

__all__ = [
    "ZerodhaTickerData",
    "extract_zerodha_quote_row",
]


def extract_zerodha_quote_row(
    raw: Any,
    *,
    target_symbol: str | None = None,
) -> tuple[Mapping[str, Any], bool, str | None]:
    """Extract `(quote_row, is_ws_scaled, matched_key)` from Kite `/quote*` or WS packet dict."""
    want = target_symbol.strip().upper() if target_symbol else None
    if isinstance(raw, Mapping):
        if raw.get("ws_raw_scaled") is True:
            return raw, True, want
        data = raw.get("data")
        if isinstance(data, Mapping):
            if want and want in data and isinstance(data[want], Mapping):
                return data[want], False, want
            for k, v in data.items():
                if want and str(k).strip().upper() == want and isinstance(v, Mapping):
                    return v, False, str(k).strip().upper()
            for k, v in data.items():
                if isinstance(v, Mapping) and (
                    "last_price" in v or "instrument_token" in v or "ohlc" in v
                ):
                    return v, False, str(k).strip().upper()
            return data, bool(data.get("ws_raw_scaled")), want
        if want and want in raw and isinstance(raw[want], Mapping):
            row = raw[want]
            return row, bool(row.get("ws_raw_scaled")), want
        return raw, bool(raw.get("ws_raw_scaled")), want
    if isinstance(raw, list) and raw and isinstance(raw[0], Mapping):
        first = raw[0]
        return first, bool(first.get("ws_raw_scaled")), want
    return {}, False, want


class ZerodhaTickerData(TickerData):
    """Frozen-safe Zerodha Kite Connect v3 REST & WebSocket Ticker container."""

    def __init__(
        self,
        ticker_info: Any,
        symbol_name: str,
        asset_type: str = "STK",
        has_been_json_encoded: bool = False,
        *,
        price_is_ws_scaled: bool | None = None,
    ) -> None:
        isolated = snapshot_payload(ticker_info)
        super().__init__(isolated, has_been_json_encoded)
        self.exchange_name: str = "ZERODHA"
        self.local_update_time: float = time.time()
        self.symbol_name: str = symbol_name
        self.asset_type: str = asset_type
        self._price_is_ws_scaled_override = price_is_ws_scaled
        self.ticker_data: Any = isolated if has_been_json_encoded else None
        self.ticker_symbol_name: str | None = None
        self.instrument_token: int | None = None
        self.server_time: float | None = None
        self.bid_price: float | None = None
        self.ask_price: float | None = None
        self.bid_volume: float | None = None
        self.ask_volume: float | None = None
        self.last_price: float | None = None
        self.last_volume: float | None = None
        self.open_24h: float | None = None
        self.high_24h: float | None = None
        self.low_24h: float | None = None
        self.prev_close: float | None = None
        self.vol_24h: float | None = None
        self.open_interest: float | None = None
        self.all_data: dict[str, Any] | None = None
        self.has_been_init_data = False

    def _resolve_token_and_exchange(self, row: Mapping[str, Any]) -> tuple[int | None, str]:
        raw_tok = row.get("instrument_token")
        tok_int: int | None = None
        if raw_tok is not None and not isinstance(raw_tok, bool):
            tok_dec = to_decimal(raw_tok, "0")
            if tok_dec > Decimal("0") and tok_dec == tok_dec.to_integral_value():
                tok_int = int(tok_dec)
        if ":" in self.symbol_name:
            return tok_int, self.symbol_name.split(":", 1)[0].strip().upper()
        if tok_int is not None:
            return tok_int, exchange_from_instrument_token(tok_int)
        return None, "NSE"

    def init_data(self) -> Self:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            self.ticker_data = decode_zerodha_json(
                self.ticker_info, container_name=type(self).__name__
            )
            self.has_been_json_encoded = True

        row, auto_scaled, matched_key = extract_zerodha_quote_row(
            self.ticker_data, target_symbol=self.symbol_name
        )
        use_scaled = (
            self._price_is_ws_scaled_override
            if self._price_is_ws_scaled_override is not None
            else auto_scaled
        )
        tok_int, exch = self._resolve_token_and_exchange(row)
        self.instrument_token = tok_int
        self.ticker_symbol_name = matched_key or self.symbol_name

        def _px(val: Any) -> float | None:
            if use_scaled:
                return opt_ws_scaled_float(val, instrument_token=tok_int, exchange=exch)
            return opt_decimal_float(val)

        self.server_time = parse_epoch_seconds(
            row.get("exchange_timestamp") or row.get("timestamp") or row.get("last_trade_time")
        )
        self.last_price = _px(row.get("last_price"))

        raw_ohlc = row.get("ohlc")
        ohlc: Mapping[str, Any] = raw_ohlc if isinstance(raw_ohlc, Mapping) else {}
        self.open_24h = _px(ohlc["open"] if "open" in ohlc else row.get("open"))
        self.high_24h = _px(ohlc["high"] if "high" in ohlc else row.get("high"))
        self.low_24h = _px(ohlc["low"] if "low" in ohlc else row.get("low"))
        self.prev_close = _px(ohlc["close"] if "close" in ohlc else row.get("close"))

        self.vol_24h = opt_decimal_float(
            row.get("volume") if row.get("volume") is not None else row.get("volume_traded")
        )
        self.last_volume = opt_decimal_float(
            row.get("last_quantity")
            if row.get("last_quantity") is not None
            else row.get("last_traded_quantity")
        )
        self.open_interest = opt_decimal_float(row.get("oi"))

        raw_depth = row.get("depth")
        if isinstance(raw_depth, Mapping):
            buys = [
                b
                for b in (raw_depth.get("buy") or [])
                if isinstance(b, Mapping)
                and to_decimal(b.get("price"), "0") > Decimal("0")
                and to_decimal(b.get("quantity"), "0") > Decimal("0")
            ]
            sells = [
                s
                for s in (raw_depth.get("sell") or [])
                if isinstance(s, Mapping)
                and to_decimal(s.get("price"), "0") > Decimal("0")
                and to_decimal(s.get("quantity"), "0") > Decimal("0")
            ]
            if buys:
                best_b = max(buys, key=lambda b: to_decimal(b.get("price"), "0"))
                self.bid_price = _px(best_b.get("price"))
                self.bid_volume = opt_decimal_float(best_b.get("quantity"))
            if sells:
                best_s = min(sells, key=lambda s: to_decimal(s.get("price"), "0"))
                self.ask_price = _px(best_s.get("price"))
                self.ask_volume = opt_decimal_float(best_s.get("quantity"))

        self.all_data = {
            "exchange_name": self.exchange_name,
            "symbol_name": self.symbol_name,
            "ticker_symbol_name": self.ticker_symbol_name,
            "instrument_token": self.instrument_token,
            "asset_type": self.asset_type,
            "server_time": self.server_time,
            "local_update_time": self.local_update_time,
            "last_price": self.last_price,
            "bid_price": self.bid_price,
            "ask_price": self.ask_price,
            "bid_volume": self.bid_volume,
            "ask_volume": self.ask_volume,
            "open_24h": self.open_24h,
            "high_24h": self.high_24h,
            "low_24h": self.low_24h,
            "prev_close": self.prev_close,
            "vol_24h": self.vol_24h,
            "last_volume": self.last_volume,
            "open_interest": self.open_interest,
            "price_unit_source": "ws_scaled" if use_scaled else "inr",
        }
        self.has_been_init_data = True
        return self

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        return dict(self.all_data or {})

    def get_exchange_name(self) -> str:
        return str(self.exchange_name)

    def get_local_update_time(self) -> float:
        return float(self.local_update_time)

    def get_symbol_name(self) -> str:
        return str(self.symbol_name)

    def get_ticker_symbol_name(self) -> str | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.ticker_symbol_name

    def get_asset_type(self) -> str:
        return str(self.asset_type)

    def get_server_time(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.server_time

    def get_bid_price(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.bid_price

    def get_ask_price(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.ask_price

    def get_bid_volume(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.bid_volume

    def get_ask_volume(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.ask_volume

    def get_last_price(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.last_price

    def get_last_volume(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.last_volume

    def get_open_24h(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.open_24h

    def get_high_24h(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.high_24h

    def get_low_24h(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.low_24h

    def get_vol_24h(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.vol_24h

    def extract_decimals_inr(self) -> dict[str, Decimal | None]:
        """Extract exact `Decimal` INR prices & BBO directly from payload without float drift."""
        if not self.has_been_init_data:
            self.init_data()
        row, auto_scaled, _matched = extract_zerodha_quote_row(
            self.ticker_data, target_symbol=self.symbol_name
        )
        use_scaled = (
            self._price_is_ws_scaled_override
            if self._price_is_ws_scaled_override is not None
            else auto_scaled
        )
        tok_int, exch = self._resolve_token_and_exchange(row)

        def _conv(raw_val: Any) -> Decimal | None:
            if raw_val is None or str(raw_val).strip() == "":
                return None
            dec = (
                ws_scaled_int_to_inr(raw_val, instrument_token=tok_int, exchange=exch)
                if use_scaled
                else to_decimal(raw_val, default=None)
            )
            return dec if (dec is not None and dec > Decimal("0")) else None

        bid_px: Decimal | None = None
        ask_px: Decimal | None = None
        bid_sz: Decimal | None = None
        ask_sz: Decimal | None = None

        raw_depth = row.get("depth")
        depth_src: Mapping[str, Any] | None = raw_depth if isinstance(raw_depth, Mapping) else None
        raw_buys = (depth_src.get("buy") if depth_src is not None else None) or []
        raw_sells = (depth_src.get("sell") if depth_src is not None else None) or []

        valid_buys = [
            (px, to_decimal(b.get("quantity"), "0"))
            for b in raw_buys
            if isinstance(b, Mapping)
            and (px := _conv(b.get("price"))) is not None
            and to_decimal(b.get("quantity"), "0") > Decimal("0")
        ]
        valid_sells = [
            (px, to_decimal(s.get("quantity"), "0"))
            for s in raw_sells
            if isinstance(s, Mapping)
            and (px := _conv(s.get("price"))) is not None
            and to_decimal(s.get("quantity"), "0") > Decimal("0")
        ]
        if valid_buys:
            valid_buys.sort(key=lambda it: it[0], reverse=True)
            bid_px, bid_sz = valid_buys[0]
        if valid_sells:
            valid_sells.sort(key=lambda it: it[0])
            ask_px, ask_sz = valid_sells[0]

        raw_ohlc = row.get("ohlc")
        ohlc: Mapping[str, Any] = raw_ohlc if isinstance(raw_ohlc, Mapping) else {}
        return {
            "last_price": _conv(row.get("last_price")),
            "bid_price": bid_px,
            "ask_price": ask_px,
            "bid_size": bid_sz,
            "ask_size": ask_sz,
            "open": _conv(ohlc["open"] if "open" in ohlc else row.get("open")),
            "high": _conv(ohlc["high"] if "high" in ohlc else row.get("high")),
            "low": _conv(ohlc["low"] if "low" in ohlc else row.get("low")),
            "close": _conv(ohlc["close"] if "close" in ohlc else row.get("close")),
        }

    def __str__(self) -> str:
        return json.dumps(self.get_all_data())

    def __repr__(self) -> str:
        return self.__str__()
