"""Frozen-safe Zerodha Kite Connect v3 Historical Candle container.

Official response structure (`GET /instruments/historical/:instrument_token/:interval`):
`{"status": "success", "data": {"candles": [["2025-01-17T09:15:00+0530", o, h, l, c, v[, oi]]]}}`
"""

from __future__ import annotations

import time
from collections.abc import Mapping, Sequence
from datetime import datetime
from decimal import Decimal
from typing import Any

from bt_api_base.containers.bars.bar import BarData
from bt_api_base.contracts.models import BarSnapshot

from bt_api_zerodha.containers._helpers import (
    ZerodhaFrozenContainerMixin,
    decode_zerodha_json,
    opt_decimal_float,
    parse_epoch_seconds,
    snapshot_payload,
)
from bt_api_zerodha.normalization import parse_zerodha_timestamp_utc, to_decimal

__all__ = [
    "ZerodhaBarData",
    "extract_zerodha_candle_rows",
    "project_zerodha_bar_snapshots",
]


def extract_zerodha_candle_rows(raw: Any) -> tuple[Sequence[Any], ...]:
    """Extract raw `[ts, o, h, l, c, v[, oi]]` rows from Kite Historical API payload."""
    if isinstance(raw, Mapping):
        data = raw.get("data")
        if isinstance(data, Mapping) and isinstance(data.get("candles"), list):
            return tuple(r for r in data["candles"] if isinstance(r, list | tuple) and len(r) >= 6)
        if isinstance(raw.get("candles"), list):
            return tuple(r for r in raw["candles"] if isinstance(r, list | tuple) and len(r) >= 6)
        if isinstance(data, list):
            return tuple(r for r in data if isinstance(r, list | tuple) and len(r) >= 6)
        return ()
    if isinstance(raw, list | tuple):
        if raw and isinstance(raw[0], list | tuple):
            return tuple(r for r in raw if isinstance(r, list | tuple) and len(r) >= 6)
        if len(raw) >= 6 and not isinstance(raw[0], list | tuple | Mapping):
            return (raw,)
    return ()


def project_zerodha_bar_snapshots(
    raw: Any,
    *,
    route: str,
    symbol: str,
    timeframe: str,
) -> tuple[BarSnapshot, ...]:
    """Project Kite `data.candles` payload into ordered frozen `BarSnapshot` tuples."""
    rows = extract_zerodha_candle_rows(raw)
    by_ts: dict[datetime, BarSnapshot] = {}
    for row in rows:
        open_dt = parse_zerodha_timestamp_utc(row[0])
        o_px = to_decimal(row[1], "0")
        h_px = to_decimal(row[2], "0")
        l_px = to_decimal(row[3], "0")
        c_px = to_decimal(row[4], "0")
        vol = to_decimal(row[5], "0")
        if min(o_px, h_px, l_px, c_px) <= Decimal("0") or vol < Decimal("0"):
            continue
        by_ts[open_dt] = BarSnapshot(
            route=route,
            symbol=symbol,
            timeframe=timeframe,
            open_time_utc=open_dt,
            open=o_px,
            high=max(o_px, h_px, l_px, c_px),
            low=min(o_px, h_px, l_px, c_px),
            close=c_px,
            volume=vol,
            is_closed=True,
        )
    return tuple(by_ts[k] for k in sorted(by_ts))


class ZerodhaBarData(ZerodhaFrozenContainerMixin, BarData):
    """Frozen-safe Zerodha Kite Connect v3 Historical Candle container."""

    def __init__(
        self,
        bar_info: Any,
        symbol_name: str = "",
        asset_type: str = "STK",
        has_been_json_encoded: bool = False,
    ) -> None:
        isolated = snapshot_payload(bar_info)
        super().__init__(isolated, has_been_json_encoded)
        self.exchange_name = "ZERODHA"
        self.symbol_name = symbol_name
        self.asset_type = asset_type
        self.local_update_time = time.time()
        self.bar_data: Any = isolated if has_been_json_encoded else None
        self.open_interest: float | None = None
        self.has_been_init_data = False

    def init_data(self) -> ZerodhaBarData:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            self.bar_data = decode_zerodha_json(self.bar_info, container_name=type(self).__name__)
            self.has_been_json_encoded = True

        rows = extract_zerodha_candle_rows(self.bar_data)
        row = rows[0] if rows else ()
        if len(row) >= 6:
            ts = parse_epoch_seconds(row[0])
            self.server_time = ts
            self.open_time = ts
            self.close_time = ts
            o_px = opt_decimal_float(row[1])
            h_px = opt_decimal_float(row[2])
            l_px = opt_decimal_float(row[3])
            c_px = opt_decimal_float(row[4])
            defined_px = [v for v in (o_px, h_px, l_px, c_px) if v is not None]
            self.open_price = o_px
            self.high_price = max(defined_px) if defined_px else h_px
            self.low_price = min(defined_px) if defined_px else l_px
            self.close_price = c_px
            self.volume = opt_decimal_float(row[5])
            self.base_asset_volume = self.volume
            self.open_interest = opt_decimal_float(row[6]) if len(row) >= 7 else None
            self.bar_status = True
        self.has_been_init_data = True
        return self

    def get_open_interest(self) -> float | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.open_interest

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        if self.all_data is not None:
            data = dict(self.all_data)
            data["open_interest"] = self.open_interest
            return data
        data = dict(super().get_all_data())
        data["open_interest"] = self.open_interest
        return data
