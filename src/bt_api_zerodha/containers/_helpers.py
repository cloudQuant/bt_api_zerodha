"""Shared pure helpers for frozen Zerodha Kite Connect v3 containers."""

from __future__ import annotations

import copy
import json
import math
from collections.abc import Mapping
from decimal import Decimal
from types import MappingProxyType
from typing import Any, cast

from bt_api_base._compat import Self
from bt_api_base.containers.auto_init_mixin import AutoInitMixin
from bt_api_base.contracts.errors import MalformedPayloadError

from bt_api_zerodha.normalization import (
    parse_zerodha_timestamp_utc,
    to_decimal,
    ws_scaled_int_to_inr,
)

__all__ = [
    "ZerodhaFrozenContainerMixin",
    "decode_zerodha_json",
    "extract_kite_margins_metrics",
    "opt_decimal_float",
    "opt_ws_scaled_float",
    "parse_epoch_seconds",
    "snapshot_payload",
    "thaw_frozen_value",
]


def thaw_frozen_value(value: Any, memo: dict[int, Any] | None = None) -> Any:
    """Recursively convert `MappingProxyType` and frozen container state back into plain objects."""
    if isinstance(value, MappingProxyType):
        return {k: thaw_frozen_value(v, memo) for k, v in value.items()}
    if isinstance(value, dict):
        return {k: thaw_frozen_value(v, memo) for k, v in value.items()}
    if isinstance(value, list):
        return [thaw_frozen_value(v, memo) for v in value]
    if isinstance(value, tuple):
        return tuple(thaw_frozen_value(v, memo) for v in value)
    if memo is not None:
        return copy.deepcopy(value, memo)
    return copy.deepcopy(value)


class ZerodhaFrozenContainerMixin(AutoInitMixin):
    """Guarantees pre-cached `all_data` before `freeze()` and `copy.deepcopy()` safety."""

    def get_all_data(self) -> dict[str, Any]:
        return dict(super().get_all_data())  # type: ignore[misc]

    def freeze(self) -> Self:
        if not self.is_frozen():
            if not getattr(self, "has_been_init_data", False):
                init_fn = getattr(self, "init_data", None)
                if callable(init_fn):
                    init_fn()
            self.get_all_data()
        super().freeze()
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Self:
        cls = type(self)
        base_cls = cls.__dict__.get("_frozen_variant_of") or cls
        was_frozen = self.is_frozen()
        clone = cast("Self", object.__new__(base_cls))
        memo[id(self)] = clone
        raw_state = object.__getattribute__(self, "__dict__")
        thawed_state = {
            k: thaw_frozen_value(v, memo) for k, v in raw_state.items() if k != "_frozen"
        }
        for list_attr in (
            "bid_price_list",
            "ask_price_list",
            "bid_volume_list",
            "ask_volume_list",
            "bid_trade_nums",
            "ask_trade_nums",
        ):
            if list_attr in thawed_state and isinstance(thawed_state[list_attr], tuple):
                thawed_state[list_attr] = list(thawed_state[list_attr])
        object.__getattribute__(clone, "__dict__").update(thawed_state)
        if was_frozen:
            clone.freeze()
        return clone


def snapshot_payload(value: Any) -> Any:
    """Create a detached plain copy of incoming JSON mappings/lists."""
    if isinstance(value, Mapping):
        return {str(k): snapshot_payload(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [snapshot_payload(v) for v in value]
    return value


def decode_zerodha_json(raw: Any, *, container_name: str) -> Any:
    """Decode JSON string/bytes or snapshot an already-parsed mapping/sequence."""
    if isinstance(raw, str | bytes):
        text = raw.decode("utf-8") if isinstance(raw, bytes) else raw
        try:
            parsed = json.loads(text)
        except Exception as exc:
            raise MalformedPayloadError(
                f"[ZERODHA] {container_name} received malformed JSON payload: {exc}"
            ) from exc
        return snapshot_payload(parsed)
    if isinstance(raw, Mapping | list | tuple):
        return snapshot_payload(raw)
    raise MalformedPayloadError(
        f"[ZERODHA] {container_name} expected JSON str or Mapping/list, got {type(raw).__name__}"
    )


def opt_decimal_float(raw: Any) -> float | None:
    """Convert numeric field to finite `float` via `Decimal`, or `None` if absent."""
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    dec = to_decimal(text, default=None)
    val = float(dec)
    return val if math.isfinite(val) else None


def opt_ws_scaled_float(
    raw: Any,
    *,
    instrument_token: int | None = None,
    exchange: str | None = None,
) -> float | None:
    """Convert Kite WebSocket scaled int32 value to INR `float`."""
    inr = ws_scaled_int_to_inr(raw, instrument_token=instrument_token, exchange=exchange)
    if inr is None:
        return None
    val = float(inr)
    return val if math.isfinite(val) else None


def parse_epoch_seconds(raw_ts: Any) -> float | None:
    """Parse Kite IST timestamp or Unix epoch seconds into `float`, or `None` if empty."""
    if raw_ts is None or isinstance(raw_ts, bool):
        return None
    text = str(raw_ts).strip()
    if not text or text == "0":
        return None
    return parse_zerodha_timestamp_utc(raw_ts).timestamp()


def _extract_single_segment_metrics(seg: Mapping[str, Any]) -> dict[str, Decimal]:
    enabled = seg.get("enabled", True)
    if enabled is False:
        return {
            "total_margin": Decimal("0"),
            "available_margin": Decimal("0"),
            "used_margin": Decimal("0"),
            "available_cash": Decimal("0"),
            "opening_balance": Decimal("0"),
            "live_balance": Decimal("0"),
            "intraday_payin": Decimal("0"),
            "collateral": Decimal("0"),
            "adhoc_margin": Decimal("0"),
            "unrealized_pnl": Decimal("0"),
            "realized_pnl": Decimal("0"),
        }

    raw_avail = seg.get("available")
    avail_map: Mapping[str, Any] = raw_avail if isinstance(raw_avail, Mapping) else {}
    raw_util = seg.get("utilised")
    util_map: Mapping[str, Any] = raw_util if isinstance(raw_util, Mapping) else {}

    cash = to_decimal(avail_map.get("cash"), "0")
    opening = to_decimal(avail_map.get("opening_balance"), "0")
    live_bal = to_decimal(avail_map.get("live_balance"), "0")
    payin = to_decimal(avail_map.get("intraday_payin"), "0")
    collateral = to_decimal(avail_map.get("collateral"), "0")
    adhoc = to_decimal(avail_map.get("adhoc_margin"), "0")
    net_val = to_decimal(seg.get("net"), "0")

    unrl_pnl = to_decimal(util_map.get("m2m_unrealised"), "0")
    real_pnl = to_decimal(util_map.get("m2m_realised"), "0")

    debits_raw = util_map.get("debits")
    if debits_raw is not None and str(debits_raw).strip() not in {"", "0", "0.0"}:
        used_margin = max(Decimal("0"), to_decimal(debits_raw, "0"))
    else:
        used_margin = max(
            Decimal("0"),
            to_decimal(util_map.get("span"), "0")
            + to_decimal(util_map.get("exposure"), "0")
            + to_decimal(util_map.get("option_premium"), "0")
            + to_decimal(util_map.get("delivery"), "0")
            + to_decimal(util_map.get("payout"), "0"),
        )

    raw_net = seg.get("net")
    has_explicit_net = (
        "net" in seg
        and raw_net is not None
        and not isinstance(raw_net, bool)
        and str(raw_net).strip() != ""
    )
    raw_live_bal = avail_map.get("live_balance")
    has_explicit_live_bal = (
        "live_balance" in avail_map
        and raw_live_bal is not None
        and not isinstance(raw_live_bal, bool)
        and str(raw_live_bal).strip() != ""
    )

    if has_explicit_net:
        available_margin = max(Decimal("0"), net_val)
    elif has_explicit_live_bal and live_bal != Decimal("0"):
        available_margin = max(Decimal("0"), live_bal)
    else:
        available_margin = max(Decimal("0"), cash + collateral + adhoc - used_margin)

    gross_funds = max(opening, cash) + collateral + adhoc
    total_margin = max(gross_funds, available_margin + used_margin)

    return {
        "total_margin": total_margin,
        "available_margin": available_margin,
        "used_margin": used_margin,
        "available_cash": cash,
        "opening_balance": opening,
        "live_balance": live_bal,
        "intraday_payin": payin,
        "collateral": collateral,
        "adhoc_margin": adhoc,
        "unrealized_pnl": unrl_pnl,
        "realized_pnl": real_pnl,
    }


def extract_kite_margins_metrics(
    raw: Any,
    *,
    segment: str | None = None,
) -> dict[str, Decimal]:
    """Extract canonical INR margin/fund metrics from `/user/margins` or `/user/margins/:segment`.

    Supports both:
    - Combined response `{"status": "success", "data": {"equity": {...}, "commodity": {...}}}`
    - Segment response `{"status": "success", "data": {"enabled": true, "net": ..., ...}}`
    """
    data: Mapping[str, Any]
    if isinstance(raw, Mapping) and isinstance(raw.get("data"), Mapping):
        data = raw["data"]
    elif isinstance(raw, Mapping):
        data = raw
    else:
        data = {}

    if segment and isinstance(data.get(segment), Mapping):
        return _extract_single_segment_metrics(data[segment])

    has_multi = isinstance(data.get("equity"), Mapping) or isinstance(
        data.get("commodity"), Mapping
    )
    if has_multi:
        keys = (
            "total_margin",
            "available_margin",
            "used_margin",
            "available_cash",
            "opening_balance",
            "live_balance",
            "intraday_payin",
            "collateral",
            "adhoc_margin",
            "unrealized_pnl",
            "realized_pnl",
        )
        totals = {k: Decimal("0") for k in keys}
        for seg_name in ("equity", "commodity"):
            seg_obj = data.get(seg_name)
            if isinstance(seg_obj, Mapping):
                part = _extract_single_segment_metrics(seg_obj)
                for k in keys:
                    totals[k] += part[k]
        return totals

    return _extract_single_segment_metrics(data)
