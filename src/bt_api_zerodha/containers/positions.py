"""Frozen-safe Zerodha Kite Connect v3 Position & Demat Holding container.

Supports:
1. `GET /portfolio/positions` (`data.net` & `data.day`: `tradingsymbol`, `exchange`,
   `instrument_token`, `product`, `quantity`, `overnight_quantity`, `multiplier`, `average_price`,
   `last_price`, `pnl`, `m2m`, `unrealised`, `realised`, `buy_price`, `sell_price`).
2. `GET /portfolio/holdings` (`data: [...]` Demat equity holdings with `isin`, `quantity`,
   `t1_quantity`, `realised_quantity`, `authorised_quantity`, `collateral_quantity`,
   `average_price`, `last_price`, `pnl`).
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from bt_api_base._compat import Self
from bt_api_base.containers.positions.position import PositionData

from bt_api_zerodha.containers._helpers import (
    ZerodhaFrozenContainerMixin,
    decode_zerodha_json,
    opt_decimal_float,
    snapshot_payload,
)
from bt_api_zerodha.normalization import to_decimal

__all__ = [
    "ZerodhaPositionData",
    "extract_zerodha_position_row",
]


def _match_position_rows_by_symbol(
    rows: list[Mapping[str, Any]],
    want: str,
) -> Mapping[str, Any]:
    for r in rows:
        exch = str(r.get("exchange") or "").strip().upper()
        tsym = str(r.get("tradingsymbol") or "").strip().upper()
        if f"{exch}:{tsym}" == want:
            return r
    if ":" not in want:
        suffix_matches = [
            r for r in rows if str(r.get("tradingsymbol") or "").strip().upper() == want
        ]
        distinct_exchanges = {str(r.get("exchange") or "").strip().upper() for r in suffix_matches}
        if suffix_matches and len(distinct_exchanges) == 1:
            return suffix_matches[0]
    return {}


def extract_zerodha_position_row(
    raw: Any,
    *,
    target_symbol: str | None = None,
    bucket: str = "net",
) -> Mapping[str, Any]:
    want = target_symbol.strip().upper() if target_symbol and target_symbol.strip() else None
    rows: list[Mapping[str, Any]] = []
    if isinstance(raw, list):
        rows = [r for r in raw if isinstance(r, Mapping)]
    elif isinstance(raw, Mapping):
        data_val = raw.get("data")
        if isinstance(data_val, Mapping):
            selected = data_val.get(bucket)
            if isinstance(selected, list):
                rows = [r for r in selected if isinstance(r, Mapping)]
            else:
                single = dict(data_val)
                if want and "tradingsymbol" in single:
                    return _match_position_rows_by_symbol([single], want)
                return single
        elif isinstance(data_val, list):
            rows = [r for r in data_val if isinstance(r, Mapping)]
        elif isinstance(raw.get(bucket), list):
            rows = [r for r in raw[bucket] if isinstance(r, Mapping)]
        else:
            if want and "tradingsymbol" in raw:
                return _match_position_rows_by_symbol([raw], want)
            return raw

    if not rows:
        return {}
    if want:
        return _match_position_rows_by_symbol(rows, want)
    return rows[0]


class ZerodhaPositionData(ZerodhaFrozenContainerMixin, PositionData):
    """Frozen-safe Zerodha Kite Connect v3 net position & Demat equity holding container."""

    def __init__(
        self,
        position_info: Any,
        symbol_name: str,
        asset_type: str = "STK",
        has_been_json_encoded: bool = False,
        *,
        target_symbol: str | None = None,
        bucket: str = "net",
    ) -> None:
        isolated = snapshot_payload(position_info)
        super().__init__(isolated, has_been_json_encoded)
        self.exchange_name = "ZERODHA"
        self.symbol_name = symbol_name
        self.asset_type = asset_type
        self.local_update_time = time.time()
        self._target_symbol = target_symbol
        self._bucket = bucket
        self.has_been_init_data = False

    def init_data(self) -> Self:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            self.position_data = decode_zerodha_json(
                self.position_info, container_name=type(self).__name__
            )
            self.has_been_json_encoded = True

        eff_target = (
            self._target_symbol
            if (self._target_symbol and self._target_symbol.strip())
            else (
                self.symbol_name.strip() if self.symbol_name and self.symbol_name.strip() else None
            )
        )
        row = extract_zerodha_position_row(
            self.position_data,
            target_symbol=eff_target,
            bucket=self._bucket,
        )
        exch = str(row.get("exchange") or "").strip().upper()
        tsym = str(row.get("tradingsymbol") or "").strip().upper()
        self.position_symbol_name = f"{exch}:{tsym}" if exch and tsym else self.symbol_name

        # Case 1: Demat Holding (`GET /portfolio/holdings` carrying `isin` / `t1_quantity`)
        if "isin" in row or "t1_quantity" in row:
            qty = to_decimal(row.get("quantity"), "0") + to_decimal(row.get("t1_quantity"), "0")
            self.position_volume = float(abs(qty))
            if qty > Decimal("0"):
                self.position_side = "LONG"
            elif qty < Decimal("0"):
                self.position_side = "SHORT"
            else:
                self.position_side = "NET"
            self.avg_price = opt_decimal_float(row.get("average_price"))
            self.mark_price = opt_decimal_float(row.get("last_price"))
            self.position_unrealized_pnl = opt_decimal_float(row.get("pnl"))
            self.margin_type = str(row.get("product") or "CNC").strip().upper()
            self.position_id = str(row.get("isin") or self.position_symbol_name)
            self.has_been_init_data = True
            return self

        # Case 2: Net / Day Trading Position (`GET /portfolio/positions`)
        self.margin_type = str(row.get("product") or "").strip().upper() or None
        net_qty = to_decimal(row.get("quantity"), "0")
        self.position_volume = float(abs(net_qty))
        if net_qty > Decimal("0"):
            self.position_side = "LONG"
            avg_dec = to_decimal(
                row.get("average_price")
                if row.get("average_price") not in (None, "", 0, 0.0)
                else row.get("buy_price"),
                "0",
            )
            self.avg_price = float(avg_dec)
        elif net_qty < Decimal("0"):
            self.position_side = "SHORT"
            avg_dec = to_decimal(
                row.get("average_price")
                if row.get("average_price") not in (None, "", 0, 0.0)
                else row.get("sell_price"),
                "0",
            )
            self.avg_price = float(abs(avg_dec))
        else:
            self.position_side = "NET"
            self.avg_price = 0.0

        self.mark_price = opt_decimal_float(row.get("last_price"))
        self.position_unrealized_pnl = opt_decimal_float(
            row.get("unrealised") if row.get("unrealised") is not None else row.get("pnl")
        )
        self.position_realized_pnl = opt_decimal_float(row.get("realised"))
        self.position_id = f"{self.position_symbol_name}:{self.margin_type or 'MIS'}"
        self.has_been_init_data = True
        return self

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        if self.all_data is not None:
            return dict(self.all_data)
        return dict(super().get_all_data())
