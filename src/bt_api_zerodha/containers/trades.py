"""Frozen-safe Zerodha Kite Connect v3 Trade container (`GET /trades`, `GET /orders/:id/trades`)."""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from bt_api_base.containers.trades.trade import TradeData

from bt_api_zerodha.containers._helpers import (
    ZerodhaFrozenContainerMixin,
    decode_zerodha_json,
    opt_decimal_float,
    parse_epoch_seconds,
    snapshot_payload,
)

__all__ = [
    "ZerodhaTradeData",
    "extract_zerodha_trade_row",
]


def extract_zerodha_trade_row(
    raw: Any,
    *,
    target_trade_id: str | None = None,
) -> Mapping[str, Any]:
    if isinstance(raw, list):
        rows = [r for r in raw if isinstance(r, Mapping)]
    elif isinstance(raw, Mapping):
        data_val = raw.get("data")
        if isinstance(data_val, list):
            rows = [r for r in data_val if isinstance(r, Mapping)]
        elif isinstance(data_val, Mapping):
            return dict(data_val)
        else:
            return raw
    else:
        return {}

    if not rows:
        return {}
    if target_trade_id:
        want = target_trade_id.strip()
        for row in rows:
            if str(row.get("trade_id") or "").strip() == want:
                return row
        return {}
    return rows[0]


class ZerodhaTradeData(ZerodhaFrozenContainerMixin, TradeData):
    """Frozen-safe Zerodha Kite Connect v3 execution trade/fill container."""

    def __init__(
        self,
        trade_info: Any,
        symbol_name: str,
        asset_type: str = "STK",
        has_been_json_encoded: bool = False,
        *,
        target_trade_id: str | None = None,
    ) -> None:
        isolated = snapshot_payload(trade_info)
        super().__init__(
            isolated,
            has_been_json_encoded=has_been_json_encoded,
            symbol_name=symbol_name,
            asset_type=asset_type,
        )
        self.exchange_name = "ZERODHA"
        self.local_update_time = time.time()
        self._target_trade_id = target_trade_id
        self.has_been_init_data = False

    def init_data(self) -> ZerodhaTradeData:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            self.trade_data = decode_zerodha_json(
                self.trade_info, container_name=type(self).__name__
            )
            self.has_been_json_encoded = True

        row = extract_zerodha_trade_row(self.trade_data, target_trade_id=self._target_trade_id)
        exch = str(row.get("exchange") or "").strip().upper()
        tsym = str(row.get("tradingsymbol") or "").strip().upper()
        self.trade_symbol_name = f"{exch}:{tsym}" if exch and tsym else str(self.symbol_name or "")
        self.trade_id = str(row.get("trade_id") or "").strip() or None
        self.order_id = str(row.get("order_id") or "").strip() or None
        self.trade_side = str(row.get("transaction_type") or "").strip().upper() or None
        self.trade_type = str(row.get("product") or "").strip().upper() or None
        self.trade_price = opt_decimal_float(row.get("average_price"))
        self.trade_volume = opt_decimal_float(row.get("quantity"))
        self.trade_time = parse_epoch_seconds(
            row.get("fill_timestamp") or row.get("exchange_timestamp") or row.get("order_timestamp")
        )
        self.server_time = self.trade_time
        self.trade_fee = 0.0
        self.trade_fee_symbol = "INR"
        self.has_been_init_data = True
        return self

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        if self.all_data is not None:
            return dict(self.all_data)
        return dict(super().get_all_data())
