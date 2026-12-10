"""Frozen-safe Zerodha Kite Connect v3 Instrument Master (`GET /instruments`) container."""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from typing import Any

from bt_api_base.containers.symbols.symbol import SymbolData

from bt_api_zerodha.containers._helpers import (
    ZerodhaFrozenContainerMixin,
    decode_zerodha_json,
    opt_decimal_float,
    snapshot_payload,
)
from bt_api_zerodha.instrument_rules import parse_kite_instruments_csv
from bt_api_zerodha.symbol_codec import normalize_zerodha_exchange

__all__ = [
    "ZerodhaSymbolData",
]


def _match_instrument_rows(
    rows: Sequence[Mapping[str, Any]],
    want: str,
) -> Mapping[str, Any]:
    for r in rows:
        raw_exch = str(r.get("exchange") or r.get("segment") or "").strip().upper()
        try:
            exch = normalize_zerodha_exchange(raw_exch) if raw_exch else ""
        except Exception:
            exch = raw_exch
        tsym = str(r.get("tradingsymbol") or "").strip().upper()
        tok = str(r.get("instrument_token") or "").strip()
        if want in {f"{exch}:{tsym}", f"{raw_exch}:{tsym}", tok}:
            return r
    if ":" not in want:
        tsym_matches = [
            r for r in rows if str(r.get("tradingsymbol") or "").strip().upper() == want
        ]
        distinct_exchanges = {
            str(r.get("exchange") or r.get("segment") or "").strip().upper() for r in tsym_matches
        }
        if len(tsym_matches) == 1 or (tsym_matches and len(distinct_exchanges) == 1):
            return tsym_matches[0]
    return {}


def _extract_instrument_row(raw: Any, *, target_symbol: str | None = None) -> Mapping[str, Any]:
    want = target_symbol.strip().upper() if target_symbol and target_symbol.strip() else None
    rows: Sequence[Mapping[str, Any]] = ()
    if isinstance(raw, str | bytes):
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        s = text.strip()
        if s and not s.startswith(("{", "[")):
            rows = parse_kite_instruments_csv(raw)
        else:
            parsed = decode_zerodha_json(raw, container_name="ZerodhaSymbolData")
            return _extract_instrument_row(parsed, target_symbol=target_symbol)
    elif isinstance(raw, list):
        rows = [r for r in raw if isinstance(r, Mapping)]
    elif isinstance(raw, Mapping):
        data_list = raw.get("data")
        if isinstance(data_list, list):
            rows = [r for r in data_list if isinstance(r, Mapping)]
        else:
            if want and ("tradingsymbol" in raw or "instrument_token" in raw):
                return _match_instrument_rows([raw], want)
            return raw

    if not rows:
        return {}
    if want:
        return _match_instrument_rows(rows, want)
    return rows[0]


class ZerodhaSymbolData(ZerodhaFrozenContainerMixin, SymbolData):
    """Frozen-safe Zerodha Kite Connect v3 instrument specification container."""

    def __init__(
        self,
        symbol_info: Any,
        has_been_json_encoded: bool = False,
        *,
        asset_type: str = "STK",
        target_symbol: str | None = None,
    ) -> None:
        isolated = snapshot_payload(symbol_info)
        super().__init__(isolated, has_been_json_encoded)
        self.exchange_name = "ZERODHA"
        self.asset_type = asset_type
        self.local_update_time = time.time()
        self._target_symbol = target_symbol
        self.symbol_data: Any = isolated if has_been_json_encoded else None
        self.instrument_token: int | None = None
        self.strike_price: float | None = None
        self.has_been_init_data = False

    def init_data(self) -> ZerodhaSymbolData:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            if isinstance(self.symbol_info, str | bytes):
                self.symbol_data = self.symbol_info
            else:
                self.symbol_data = decode_zerodha_json(
                    self.symbol_info, container_name=type(self).__name__
                )
            self.has_been_json_encoded = True

        row = _extract_instrument_row(self.symbol_data, target_symbol=self._target_symbol)
        raw_exch = str(row.get("exchange") or row.get("segment") or "").strip().upper()
        try:
            exch = normalize_zerodha_exchange(raw_exch) if raw_exch else ""
        except Exception:
            exch = raw_exch
        tsym = str(row.get("tradingsymbol") or "").strip().upper()
        self.symbol_name = f"{exch}:{tsym}" if exch and tsym else tsym
        self.base_asset = tsym or None
        self.quote_asset = "INR"
        self.fee_currency = "INR"

        tok_raw = opt_decimal_float(row.get("instrument_token"))
        self.instrument_token = int(tok_raw) if (tok_raw is not None and tok_raw > 0) else None

        default_tick = 0.0025 if exch in {"CDS", "BCD"} else 0.05
        tick = opt_decimal_float(row.get("tick_size"))
        self.price_unit = tick if (tick is not None and tick > 0) else default_tick

        lot = opt_decimal_float(row.get("lot_size"))
        eff_lot = lot if (lot is not None and lot > 0) else 1.0
        self.qty_unit = eff_lot
        self.min_qty = eff_lot
        self.contract_multiplier = 1.0

        strike = opt_decimal_float(row.get("strike"))
        self.strike_price = strike if (strike is not None and strike > 0) else None
        self.order_types = ("LIMIT", "MARKET", "SL", "SL-M")
        self.time_in_force = ("DAY", "IOC", "TTL")
        self.has_been_init_data = True
        return self

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        if self.all_data is not None:
            data = dict(self.all_data)
            data["instrument_token"] = self.instrument_token
            data["price_tick"] = self.price_unit
            data["strike_price"] = self.strike_price
            return data
        data = dict(super().get_all_data())
        data["instrument_token"] = self.instrument_token
        data["price_tick"] = self.price_unit
        data["strike_price"] = self.strike_price
        return data
