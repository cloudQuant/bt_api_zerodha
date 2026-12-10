"""Shared pure helpers for frozen Zerodha Kite Connect v3 containers."""

from __future__ import annotations

import json
import math
from collections.abc import Mapping
from decimal import Decimal
from typing import Any

from bt_api_base.contracts.errors import MalformedPayloadError

from bt_api_zerodha.normalization import (
    parse_zerodha_timestamp_utc,
    to_decimal,
    ws_scaled_int_to_inr,
)

__all__ = [
    "decode_zerodha_json",
    "extract_kite_margins_metrics",
    "opt_decimal_float",
    "opt_ws_scaled_float",
    "parse_epoch_seconds",
    "snapshot_payload",
]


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

    if "net" in seg and net_val >= Decimal("0"):
        available_margin = net_val
    elif live_bal > Decimal("0"):
        available_margin = live_bal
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
