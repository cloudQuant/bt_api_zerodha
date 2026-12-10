"""Frozen-safe Zerodha Kite Connect v3 Order container (`POST /orders/:variety`, `GET /orders*`).

Honors official Kite Connect v3 Orders specification (`https://kite.trade/docs/connect/v3/orders/`):
- `"When an order is successfully placed, the API returns an order_id. The status of the order is
  not known at the moment of placing because of the aforementioned reasons... Successful placement
  of an order via the API does not imply its successful execution."`
  Therefore `{"status": "success", "data": {"order_id": "220303000308932"}}` without `status` inside
  `data` maps strictly to `OrderStatus.SUBMITTED` for `place_order`, `OrderStatus.CANCELED` for
  `cancel_order`, and `OrderStatus.ACCEPTED` for `modify_order` (NEVER fake `FILLED`!).
- `GET /orders/:order_id` returns a chronological state-transition array
  `data: [stage_1, ..., stage_n]`; `extract_zerodha_order_row` selects the **latest** matching
  entry (`rows[-1]`)!
- Supports WebSocket text order postbacks (`{"type": "order", "data": {...}}`) and WebHook JSON.
"""

from __future__ import annotations

import time
from collections.abc import Mapping
from typing import Any

from bt_api_base._compat import Self
from bt_api_base.containers.orders.order import OrderData, OrderStatus

from bt_api_zerodha.containers._helpers import (
    ZerodhaFrozenContainerMixin,
    decode_zerodha_json,
    opt_decimal_float,
    parse_epoch_seconds,
    snapshot_payload,
)

__all__ = [
    "ZerodhaOrderData",
    "extract_zerodha_order_row",
    "map_zerodha_container_order_status",
]

_KITE_CONTAINER_STATUS_MAP: dict[str, OrderStatus] = {
    "SUBMITTED": OrderStatus.SUBMITTED,
    "PUT ORDER REQ RECEIVED": OrderStatus.SUBMITTED,
    "VALIDATION PENDING": OrderStatus.SUBMITTED,
    "OPEN PENDING": OrderStatus.SUBMITTED,
    "MODIFY VALIDATION PENDING": OrderStatus.SUBMITTED,
    "MODIFY PENDING": OrderStatus.SUBMITTED,
    "AMO REQ RECEIVED": OrderStatus.SUBMITTED,
    "AFTER MARKET ORDER REQ RECEIVED": OrderStatus.SUBMITTED,
    "OPEN": OrderStatus.ACCEPTED,
    "TRIGGER PENDING": OrderStatus.ACCEPTED,
    "CANCEL PENDING": OrderStatus.ACCEPTED,
    "MODIFIED": OrderStatus.ACCEPTED,
    "UPDATE": OrderStatus.PARTIAL,
    "PARTIALLY FILLED": OrderStatus.PARTIAL,
    "COMPLETE": OrderStatus.COMPLETED,
    "COMPLETED": OrderStatus.COMPLETED,
    "FILLED": OrderStatus.COMPLETED,
    "CANCELLED": OrderStatus.CANCELED,
    "CANCELED": OrderStatus.CANCELED,
    "CANCELLED AMO": OrderStatus.CANCELED,
    "REJECTED": OrderStatus.REJECTED,
    "EXPIRED": OrderStatus.EXPIRED,
}


def map_zerodha_container_order_status(
    raw_status: Any,
    *,
    filled_qty: float | None = None,
    pending_qty: float | None = None,
    is_place_ack: bool = False,
    ack_order_status: OrderStatus = OrderStatus.SUBMITTED,
) -> OrderStatus:
    text = str(raw_status or "").strip().upper()
    if not text:
        return ack_order_status if is_place_ack else OrderStatus.UNKNOWN
    if text in {"OPEN", "UPDATE", "MODIFIED"} and filled_qty is not None and filled_qty > 0:
        if pending_qty is not None and pending_qty <= 0:
            return OrderStatus.COMPLETED
        return OrderStatus.PARTIAL
    return _KITE_CONTAINER_STATUS_MAP.get(text, OrderStatus.UNKNOWN)


def extract_zerodha_order_row(
    raw: Any,
    *,
    target_order_id: str | None = None,
) -> Mapping[str, Any]:
    """Extract authoritative order dict from REST `POST`/`GET /orders`, `GET /orders/:id`, or WS.

    Note: `GET /orders/:order_id` returns chronological stages `[stage_0, ..., stage_latest]`, so
    when multiple stages match the same `order_id` (or when `target_order_id` is omitted and all
    elements share the same `order_id`), the **last** element is the current authoritative state!
    """
    if isinstance(raw, list):
        rows = [r for r in raw if isinstance(r, Mapping)]
    elif isinstance(raw, Mapping):
        if raw.get("type") == "order" and isinstance(raw.get("data"), Mapping):
            single = dict(raw["data"])
            if (
                target_order_id
                and single.get("order_id")
                and str(single.get("order_id")).strip() != target_order_id.strip()
            ):
                return {}
            return single
        data_val = raw.get("data")
        if isinstance(data_val, list):
            rows = [r for r in data_val if isinstance(r, Mapping)]
        elif isinstance(data_val, Mapping):
            single = dict(data_val)
            if (
                target_order_id
                and single.get("order_id")
                and str(single.get("order_id")).strip() != target_order_id.strip()
            ):
                return {}
            return single
        else:
            if (
                target_order_id
                and raw.get("order_id")
                and str(raw.get("order_id")).strip() != target_order_id.strip()
            ):
                return {}
            return raw
    else:
        return {}

    if not rows:
        return {}
    if target_order_id:
        want = target_order_id.strip()
        matched = [r for r in rows if str(r.get("order_id") or "").strip() == want]
        return matched[-1] if matched else {}

    first_oid = str(rows[0].get("order_id") or "").strip()
    if first_oid and all(str(r.get("order_id") or "").strip() == first_oid for r in rows):
        return rows[-1]
    return rows[0]


class ZerodhaOrderData(ZerodhaFrozenContainerMixin, OrderData):
    """Frozen-safe Zerodha Kite Connect v3 order container."""

    def __init__(
        self,
        order_info: Any,
        symbol_name: str,
        asset_type: str = "STK",
        has_been_json_encoded: bool = False,
        *,
        target_order_id: str | None = None,
        ack_order_status: OrderStatus = OrderStatus.SUBMITTED,
    ) -> None:
        isolated = snapshot_payload(order_info)
        super().__init__(isolated, has_been_json_encoded)
        self.exchange_name = "ZERODHA"
        self.symbol_name = symbol_name
        self.asset_type = asset_type
        self.local_update_time = time.time()
        self._target_order_id = target_order_id
        self._ack_order_status = ack_order_status
        self.exchange_order_id: str | None = None
        self.has_been_init_data = False

    def init_data(self) -> Self:
        if self.has_been_init_data:
            return self
        if not self.has_been_json_encoded:
            self.order_data = decode_zerodha_json(
                self.order_info, container_name=type(self).__name__
            )
            self.has_been_json_encoded = True

        row = extract_zerodha_order_row(self.order_data, target_order_id=self._target_order_id)
        is_ack_only = bool(row.get("order_id") and "status" not in row)

        exch = str(row.get("exchange") or "").strip().upper()
        tsym = str(row.get("tradingsymbol") or "").strip().upper()
        self.order_exchange_id = exch or None
        self.order_symbol_name = f"{exch}:{tsym}" if exch and tsym else self.symbol_name
        self.order_id = str(row.get("order_id") or "").strip() or None
        self.exchange_order_id = str(row.get("exchange_order_id") or "").strip() or None

        tag_val = str(row.get("tag") or "").strip()
        if not tag_val and isinstance(row.get("tags"), list) and row["tags"]:
            tag_val = str(row["tags"][0] or "").strip()
        self.client_order_id = tag_val or None

        side_raw = str(row.get("transaction_type") or "").strip().upper()
        self.order_side = side_raw if side_raw in {"BUY", "SELL"} else None
        self.order_type = str(row.get("order_type") or "").strip().upper() or None
        self.origin_order_type = str(row.get("product") or "").strip().upper() or None
        self.order_time_in_force = str(row.get("validity") or "").strip().upper() or None

        filled = opt_decimal_float(row.get("filled_quantity"))
        pending = opt_decimal_float(row.get("pending_quantity"))
        qty = opt_decimal_float(row.get("quantity"))
        if qty is None and filled is not None and pending is not None:
            qty = filled + pending
        self.order_size = qty
        default_ack_exec = (
            0.0 if (is_ack_only and self._ack_order_status == OrderStatus.SUBMITTED) else None
        )
        self.executed_qty = filled if filled is not None else default_ack_exec
        self.order_price = opt_decimal_float(row.get("price"))
        self.order_avg_price = opt_decimal_float(row.get("average_price"))
        self.stop_loss_trigger_price = opt_decimal_float(row.get("trigger_price"))
        self.order_status = map_zerodha_container_order_status(
            row.get("status"),
            filled_qty=filled,
            pending_qty=pending,
            is_place_ack=is_ack_only,
            ack_order_status=self._ack_order_status,
        )
        self.server_time = parse_epoch_seconds(
            row.get("exchange_update_timestamp")
            or row.get("exchange_timestamp")
            or row.get("order_timestamp")
        )
        self.has_been_init_data = True
        return self

    def get_exchange_order_id(self) -> str | None:
        if not self.has_been_init_data:
            self.init_data()
        return self.exchange_order_id

    def get_all_data(self) -> dict[str, Any]:
        if not self.has_been_init_data:
            self.init_data()
        if self.all_data is not None:
            data = dict(self.all_data)
            data["exchange_order_id"] = self.exchange_order_id
            return data
        data = dict(super().get_all_data())
        data["exchange_order_id"] = self.exchange_order_id
        return data
