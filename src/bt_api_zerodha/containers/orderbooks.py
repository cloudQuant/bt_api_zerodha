"""Frozen-safe Zerodha Kite Connect v3 OrderBook / 5-Level Market Depth container.

Supports:
1. REST Full Market Quote (`GET /quote?i=NSE:INFY`):
   `data["NSE:INFY"].depth.buy` & `depth.sell` (`{"price": 1548.45, "quantity": 120, "orders": 4}`).
2. WebSocket `full` mode (`wss://ws.kite.trade`, 184-byte binary packet):
   5 Bid entries (`[64:124]`) + 5 Offer/Ask entries (`[124:184]`), each 12 bytes
   (`>iiH2x`: `quantity:int32`, `price:int32`, `orders:uint16`, `2-byte padding`), scaled by segment
   (`÷ 100` paise, `÷ 1e4` `BCD`/`NCO`, `÷ 1e7` `CDS`).
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from bt_api_base._compat import Self
from bt_api_base.containers.orderbooks.orderbook import OrderBookData

from bt_api_zerodha.containers._helpers import (
    ZerodhaFrozenContainerMixin,
    decode_zerodha_json,
    snapshot_payload,
)
from bt_api_zerodha.containers.tickers import extract_zerodha_quote_row
from bt_api_zerodha.normalization import to_decimal, ws_scaled_int_to_inr
from bt_api_zerodha.symbol_codec import exchange_from_instrument_token

__all__ = [
    "ZerodhaOrderBookData",
    "parse_zerodha_depth_side",
]


def parse_zerodha_depth_side(
    levels: Any,
    *,
    descending: bool,
    price_is_ws_scaled: bool = False,
    instrument_token: int | None = None,
    exchange: str = "NSE",
) -> tuple[tuple[Decimal, Decimal, int], ...]:
    """Parse, aggregate same-price levels, and sort Kite 5-level market depth in INR `Decimal`."""
    if not isinstance(levels, list | tuple):
        return ()
    aggregated: dict[Decimal, tuple[Decimal, int]] = {}
    for item in levels:
        if not isinstance(item, Mapping):
            continue
        raw_px = item.get("price")
        raw_qty = item.get("quantity")
        if raw_px is None or raw_qty is None:
            continue
        px = (
            ws_scaled_int_to_inr(raw_px, instrument_token=instrument_token, exchange=exchange)
            if price_is_ws_scaled
            else to_decimal(raw_px, "0")
        )
        qty = to_decimal(raw_qty, "0")
        orders = int(to_decimal(item.get("orders", 0), "0"))
        if px is None or px <= Decimal("0") or qty <= Decimal("0"):
            continue
        prev_qty, prev_orders = aggregated.get(px, (Decimal("0"), 0))
        aggregated[px] = (prev_qty + qty, prev_orders + max(0, orders))

    sorted_prices = sorted(aggregated.keys(), reverse=descending)
    return tuple((px, aggregated[px][0], aggregated[px][1]) for px in sorted_prices)


class ZerodhaOrderBookData(ZerodhaFrozenContainerMixin, OrderBookData):
    """Frozen-safe Zerodha Kite Connect v3 5-level Market Depth container."""

    def __init__(
        self,
        order_book_info: Any,
        symbol_name: str,
        asset_type: str = "STK",
        has_been_json_encoded: bool = False,
        *,
        price_is_ws_scaled: bool | None = None,
    ) -> None:
        isolated = snapshot_payload(order_book_info)
        super().__init__(isolated, has_been_json_encoded)
        self.exchange_name = "ZERODHA"
        self.symbol_name = symbol_name
        self.asset_type = asset_type
        self.local_update_time = time.time()
        self._price_is_ws_scaled_override = price_is_ws_scaled
        self.sequence: int | None = None
        self._decimal_levels: (
            tuple[tuple[tuple[Decimal, Decimal], ...], tuple[tuple[Decimal, Decimal], ...]] | None
        ) = None
        self.has_been_init_data = False

    def _resolve_levels(
        self,
    ) -> tuple[
        str,
        int | None,
        tuple[tuple[Decimal, Decimal, int], ...],
        tuple[tuple[Decimal, Decimal, int], ...],
    ]:
        row, auto_scaled, matched_key = extract_zerodha_quote_row(
            self.order_book_data, target_symbol=self.symbol_name
        )
        use_scaled = (
            self._price_is_ws_scaled_override
            if self._price_is_ws_scaled_override is not None
            else auto_scaled
        )
        sym_name = matched_key or str(self.symbol_name or "")
        raw_tok = row.get("instrument_token")
        tok_int: int | None = None
        if raw_tok is not None and not isinstance(raw_tok, bool):
            tok_dec = to_decimal(raw_tok, "0")
            if tok_dec > Decimal("0") and tok_dec == tok_dec.to_integral_value():
                tok_int = int(tok_dec)

        if ":" in sym_name:
            exch = sym_name.split(":", 1)[0].strip().upper()
        elif tok_int is not None:
            exch = exchange_from_instrument_token(tok_int)
        else:
            exch = "NSE"

        depth_map = row.get("depth") if isinstance(row.get("depth"), Mapping) else row
        buy_raw = depth_map.get("buy") if isinstance(depth_map, Mapping) else None
        sell_raw = depth_map.get("sell") if isinstance(depth_map, Mapping) else None

        bids = parse_zerodha_depth_side(
            buy_raw,
            descending=True,
            price_is_ws_scaled=use_scaled,
            instrument_token=tok_int,
            exchange=exch,
        )
        asks = parse_zerodha_depth_side(
            sell_raw,
            descending=False,
            price_is_ws_scaled=use_scaled,
            instrument_token=tok_int,
            exchange=exch,
        )
        return sym_name, None, bids, asks

    def init_data(self) -> Self:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            self.order_book_data = decode_zerodha_json(
                self.order_book_info, container_name=type(self).__name__
            )
            self.has_been_json_encoded = True

        sym_out, seq, bids, asks = self._resolve_levels()
        self.order_book_symbol_name = sym_out
        self.sequence = seq
        self.bid_price_list = [float(px) for px, _qty, _cnt in bids]
        self.bid_volume_list = [float(qty) for _px, qty, _cnt in bids]
        self.bid_trade_nums = [cnt for _px, _qty, cnt in bids]
        self.ask_price_list = [float(px) for px, _qty, _cnt in asks]
        self.ask_volume_list = [float(qty) for _px, qty, _cnt in asks]
        self.ask_trade_nums = [cnt for _px, _qty, cnt in asks]
        self._decimal_levels = (
            tuple((px, qty) for px, qty, _ in bids),
            tuple((px, qty) for px, qty, _ in asks),
        )
        self.all_data = {
            "exchange_name": self.exchange_name,
            "symbol_name": self.symbol_name,
            "asset_type": self.asset_type,
            "order_book_symbol_name": self.order_book_symbol_name,
            "local_update_time": self.local_update_time,
            "server_time": self.server_time,
            "bid_price_list": list(self.bid_price_list),
            "ask_price_list": list(self.ask_price_list),
            "bid_volume_list": list(self.bid_volume_list),
            "ask_volume_list": list(self.ask_volume_list),
            "bid_trade_nums": list(self.bid_trade_nums),
            "ask_trade_nums": list(self.ask_trade_nums),
        }
        self.has_been_init_data = True
        return self

    def get_bid_price_list(self) -> list[float]:
        if not self.has_been_init_data:
            self.init_data()
        return list(self.bid_price_list or ())

    def get_ask_price_list(self) -> list[float]:
        if not self.has_been_init_data:
            self.init_data()
        return list(self.ask_price_list or ())

    def get_bid_volume_list(self) -> list[float]:
        if not self.has_been_init_data:
            self.init_data()
        return list(self.bid_volume_list or ())

    def get_ask_volume_list(self) -> list[float]:
        if not self.has_been_init_data:
            self.init_data()
        return list(self.ask_volume_list or ())

    def get_bid_trade_nums(self) -> list[int]:
        if not self.has_been_init_data:
            self.init_data()
        return list(self.bid_trade_nums or ())

    def get_ask_trade_nums(self) -> list[int]:
        if not self.has_been_init_data:
            self.init_data()
        return list(self.ask_trade_nums or ())

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        base = dict(self.all_data or {})
        for list_key in (
            "bid_price_list",
            "ask_price_list",
            "bid_volume_list",
            "ask_volume_list",
            "bid_trade_nums",
            "ask_trade_nums",
        ):
            val = base.get(list_key)
            if isinstance(val, list | tuple):
                base[list_key] = list(val)
        return base

    def extract_decimal_levels(
        self,
    ) -> tuple[tuple[tuple[Decimal, Decimal], ...], tuple[tuple[Decimal, Decimal], ...]]:
        """Return exact `(bids, asks)` tuples in INR `Decimal` without float loss."""
        if not self.has_been_init_data:
            self.init_data()
        if self._decimal_levels is not None:
            return self._decimal_levels
        _sym, _seq, bids, asks = self._resolve_levels()
        return (
            tuple((px, qty) for px, qty, _ in bids),
            tuple((px, qty) for px, qty, _ in asks),
        )
