"""Decimal normalization, Kite WS binary price divisors, IST timestamps, and order `tag` rules.

Grounded verbatim in official Kite Connect v3 documentation:
1. Price unit separation (REST & `/instruments` CSV vs WebSocket binary packets):
   - All REST JSON responses (`/quote`, `/quote/ohlc`, `/quote/ltp`, `/instruments/historical/*`,
     `/orders*`, `/trades`, `/portfolio/*`, `/user/margins*`) AND `/instruments` CSV report prices
     directly in **INR Rupees** (`0.05`, `1548.50`, `84.2525`).
   - WebSocket (`wss://ws.kite.trade`) binary packets store prices as 32-bit Big-Endian integers
     scaled by segment (`segment = instrument_token & 0xff`, per `pykiteconnect/ticker.py`):
     - `CDS` (`segment == 3`): divide by `10,000,000` (`1e7`, 4 decimal places).
     - `BCD` / `NCO` (`segment in {6, 12}`): divide by `10,000` (`1e4`).
     - All other segments (`NSE=1`, `NFO=2`, `BSE=4`, `BFO=5`, `MCX=7`, `INDICES=9`): in **paise**,
       divide by `100`!
2. Order `tag` constraint:
   - Official Kite Connect v3 Orders documentation allows `tag` up to **20 characters**
     (alphanumeric, underscore, hyphen). `derive_zerodha_order_tag()` enforces `1..20` chars.
3. Historical candle intervals:
   - Official `/instruments/historical/:instrument_token/:interval` supports ONLY:
     `minute`, `3minute`, `5minute`, `10minute`, `15minute`, `30minute`, `60minute`, `day`.
   - Legacy `exchange_data.py` fabricated `"1W": "week"` (which does NOT exist in Kite Connect v3);
     requesting `"1W"` / `"week"` now fails closed with `ContractError`.
4. Timestamps:
   - Official Kite timestamps use Indian Standard Time (`Asia/Kolkata`, UTC+05:30), formatted
     `yyyy-mm-dd hh:mm:ss` or ISO-8601 `2025-01-17T09:15:00+0530`.
"""

from __future__ import annotations

import hashlib
import math
import re
from datetime import UTC, datetime
from decimal import Decimal, InvalidOperation
from typing import Any
from zoneinfo import ZoneInfo

from bt_api_base.contracts.errors import (
    ContractError,
    UnsupportedQuantityConversionError,
)
from bt_api_base.contracts.models import InstrumentSpec, OrderRequest
from bt_api_base.contracts.plugins import VenueNormalizationSpec

_IST = ZoneInfo("Asia/Kolkata")
_PAISE_DIVISOR = Decimal("100")
_BCD_DIVISOR = Decimal("10000")
_CDS_DIVISOR = Decimal("10000000")
_TAG_RE = re.compile(r"^[A-Za-z0-9_-]{1,20}$")

ZERODHA_MAX_TAG_LEN = 20
ALLOWED_ZERODHA_QUANTITY_UNITS: frozenset[str] = frozenset({"shares", "lots", "base"})

# Official Kite Historical API intervals: key -> (kite_interval, seconds_per_bar, max_days_span)
# Limits: minute (60d), 3/5/10minute (100d), 15/30minute (200d), 60minute (400d), day (2000d)
TIMEFRAME_TO_KITE_INTERVAL: dict[str, tuple[str, int, int]] = {
    "1m": ("minute", 60, 60),
    "1min": ("minute", 60, 60),
    "minute": ("minute", 60, 60),
    "3m": ("3minute", 180, 100),
    "3min": ("3minute", 180, 100),
    "3minute": ("3minute", 180, 100),
    "5m": ("5minute", 300, 100),
    "5min": ("5minute", 300, 100),
    "5minute": ("5minute", 300, 100),
    "10m": ("10minute", 600, 100),
    "10min": ("10minute", 600, 100),
    "10minute": ("10minute", 600, 100),
    "15m": ("15minute", 900, 200),
    "15min": ("15minute", 900, 200),
    "15minute": ("15minute", 900, 200),
    "30m": ("30minute", 1800, 200),
    "30min": ("30minute", 1800, 200),
    "30minute": ("30minute", 1800, 200),
    "1h": ("60minute", 3600, 400),
    "60m": ("60minute", 3600, 400),
    "60min": ("60minute", 3600, 400),
    "60minute": ("60minute", 3600, 400),
    "1d": ("day", 86400, 2000),
    "d": ("day", 86400, 2000),
    "day": ("day", 86400, 2000),
}

_NUMERIC_EPOCH_RE = re.compile(r"^[+-]?\d+(?:\.\d+)?$")
_IST_DATETIME_FORMATS: tuple[str, ...] = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%d",
)
_IST_TIME_ONLY_FORMATS: tuple[str, ...] = (
    "%H:%M:%S.%f",
    "%H:%M:%S",
    "%H:%M",
)

__all__ = [
    "ALLOWED_ZERODHA_QUANTITY_UNITS",
    "TIMEFRAME_TO_KITE_INTERVAL",
    "ZERODHA_MAX_TAG_LEN",
    "build_zerodha_normalization_spec",
    "derive_zerodha_order_tag",
    "format_kite_ist_datetime",
    "is_fill_after_cursor",
    "kite_ws_divisor_for_token",
    "parse_strict_bool",
    "parse_strict_int",
    "parse_zerodha_fills_cursor",
    "parse_zerodha_timestamp_utc",
    "resolve_kite_candle_interval",
    "resolve_order_quantity_shares",
    "to_decimal",
    "validate_zerodha_quantity_unit",
    "ws_scaled_int_to_inr",
]


def build_zerodha_normalization_spec() -> VenueNormalizationSpec:
    """Declarative normalization spec for `ZERODHA___STK`."""
    return VenueNormalizationSpec(
        venue="ZERODHA",
        market_type="STK",
        default_quantity_unit="shares",
        requires_explicit_close_offset=False,
        supports_client_order_id=True,
    )


def to_decimal(raw: Any, default: str | None = "0") -> Decimal:
    """Convert numeric/string input to exact finite `Decimal`."""
    if raw is None or isinstance(raw, bool):
        if default is None:
            raise ContractError(f"[ZERODHA] Cannot convert {raw!r} to Decimal")
        return Decimal(default)
    if isinstance(raw, Decimal):
        if not raw.is_finite():
            raise ContractError(f"[ZERODHA] Non-finite Decimal value: {raw!r}")
        return raw
    if isinstance(raw, int):
        return Decimal(raw)
    text = str(raw) if isinstance(raw, float) else str(raw).strip()
    text = text.replace(",", "")
    if not text:
        if default is None:
            raise ContractError("[ZERODHA] Empty string cannot convert to Decimal")
        return Decimal(default)
    try:
        dec = Decimal(text)
    except InvalidOperation as exc:
        if default is None:
            raise ContractError(f"[ZERODHA] Invalid Decimal text {raw!r}") from exc
        return Decimal(default)
    if not dec.is_finite():
        raise ContractError(f"[ZERODHA] Non-finite numeric value {raw!r}")
    return dec


def parse_strict_int(
    value: Any,
    *,
    field_name: str,
    min_value: int | None = None,
    max_value: int | None = None,
) -> int:
    """Parse an exact integer value, rejecting `bool`, `None`, and fractional numbers."""
    if value is None or isinstance(value, bool):
        raise ContractError(
            f"[ZERODHA] {field_name} must be an integer (bool/None rejected), got {value!r}"
        )
    dec = to_decimal(value, default=None)
    if dec != dec.to_integral_value():
        raise ContractError(
            f"[ZERODHA] {field_name} must be an exact integer without fractional part, "
            f"got {value!r}"
        )
    parsed = int(dec)
    if min_value is not None and parsed < min_value:
        raise ContractError(f"[ZERODHA] {field_name} must be >= {min_value}, got {parsed}")
    if max_value is not None and parsed > max_value:
        raise ContractError(f"[ZERODHA] {field_name} must be <= {max_value}, got {parsed}")
    return parsed


def parse_strict_bool(value: Any, *, field_name: str) -> bool:
    """Parse an explicit boolean flag without Python's `bool('false') == True` trap."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        if value == 1:
            return True
        if value == 0:
            return False
        raise ContractError(f"[ZERODHA] {field_name} integer boolean must be 0 or 1, got {value!r}")
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in {"true", "1", "yes"}:
            return True
        if norm in {"false", "0", "no"}:
            return False
    raise ContractError(
        f"[ZERODHA] {field_name} must be a boolean or 'true'/'false', got {value!r}"
    )


def kite_ws_divisor_for_token(
    *,
    instrument_token: int | None = None,
    exchange: str | None = None,
) -> Decimal:
    """Return official Kite WS binary price divisor by `instrument_token & 0xff` or exchange."""
    if instrument_token is not None and int(instrument_token) > 0:
        seg = int(instrument_token) & 0xFF
        if seg == 3:  # CDS
            return _CDS_DIVISOR
        if seg in {6, 12}:  # BCD, NCO
            return _BCD_DIVISOR
        return _PAISE_DIVISOR

    if exchange:
        norm_exch = exchange.strip().upper()
        if norm_exch == "CDS":
            return _CDS_DIVISOR
        if norm_exch in {"BCD", "NCO"}:
            return _BCD_DIVISOR
    return _PAISE_DIVISOR


def ws_scaled_int_to_inr(
    raw_value: Any,
    *,
    instrument_token: int | None = None,
    exchange: str | None = None,
) -> Decimal | None:
    """Convert Kite WebSocket binary integer price into exact INR `Decimal`."""
    if raw_value is None or isinstance(raw_value, bool):
        return None
    dec = to_decimal(raw_value, default=None)
    divisor = kite_ws_divisor_for_token(instrument_token=instrument_token, exchange=exchange)
    return dec / divisor


def parse_zerodha_timestamp_utc(raw_ts: Any) -> datetime:
    """Parse Kite IST timestamps (`yyyy-mm-dd hh:mm:ss`, `HH:MM:SS`, ISO, epoch) to UTC."""
    if isinstance(raw_ts, datetime):
        if raw_ts.tzinfo is None:
            return raw_ts.replace(tzinfo=_IST).astimezone(UTC)
        return raw_ts.astimezone(UTC)

    if isinstance(raw_ts, int | float | Decimal) and not isinstance(raw_ts, bool):
        val = float(raw_ts)
        if not math.isfinite(val) or val <= 0:
            return datetime.now(UTC)
        if val > 10_000_000_000:
            val /= 1000.0
        return datetime.fromtimestamp(val, tz=UTC)

    text = str(raw_ts or "").strip()
    if not text or text == "0":
        return datetime.now(UTC)

    if _NUMERIC_EPOCH_RE.match(text):
        val = float(text)
        if not math.isfinite(val) or val <= 0:
            return datetime.now(UTC)
        if val > 10_000_000_000:
            val /= 1000.0
        return datetime.fromtimestamp(val, tz=UTC)

    # Handle `+0530` without colon for Python <3.11 edge formats or standard ISO-8601
    try:
        iso_dt = datetime.fromisoformat(text)
        if iso_dt.tzinfo is None:
            return iso_dt.replace(tzinfo=_IST).astimezone(UTC)
        return iso_dt.astimezone(UTC)
    except ValueError:
        pass

    for fmt in _IST_DATETIME_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            if dt.tzinfo is None:
                return dt.replace(tzinfo=_IST).astimezone(UTC)
            return dt.astimezone(UTC)
        except ValueError:
            continue

    for t_fmt in _IST_TIME_ONLY_FORMATS:
        try:
            t_only = datetime.strptime(text, t_fmt).time()
            today_ist = datetime.now(_IST).date()
            return datetime.combine(today_ist, t_only, tzinfo=_IST).astimezone(UTC)
        except ValueError:
            continue

    return datetime.now(UTC)


def format_kite_ist_datetime(dt_utc: datetime) -> str:
    """Format a datetime as official Kite Historical API `'yyyy-mm-dd hh:mm:ss'` in IST."""
    dt_ist = (
        dt_utc.replace(tzinfo=UTC).astimezone(_IST)
        if dt_utc.tzinfo is None
        else dt_utc.astimezone(_IST)
    )
    return dt_ist.strftime("%Y-%m-%d %H:%M:%S")


def resolve_kite_candle_interval(timeframe: str) -> tuple[str, int, int]:
    """Map timeframe (`'1m'`, `'5m'`, `'1h'`, `'1d'`, `'minute'`, `'day'`) to Kite interval."""
    key = str(timeframe or "").strip().lower()
    entry = TIMEFRAME_TO_KITE_INTERVAL.get(key)
    if entry is None:
        supported = sorted(
            {"minute", "3minute", "5minute", "10minute", "15minute", "30minute", "60minute", "day"}
        )
        raise ContractError(
            f"[ZERODHA] Unsupported Kite Historical API interval {timeframe!r}; "
            f"official /instruments/historical supports only {supported} "
            "(legacy fake '1W'/'week' does not exist in Kite Connect v3)"
        )
    return entry


def validate_zerodha_quantity_unit(route: str, request: OrderRequest) -> None:
    """Validate `OrderRequest.quantity_unit` on `ZERODHA___STK` (`shares`, `lots`, or `base`)."""
    if request.quantity_unit not in ALLOWED_ZERODHA_QUANTITY_UNITS:
        raise UnsupportedQuantityConversionError(
            f"[{route}] Unsupported quantity_unit={request.quantity_unit!r}; "
            f"expected one of {sorted(ALLOWED_ZERODHA_QUANTITY_UNITS)}"
        )


def resolve_order_quantity_shares(
    request: OrderRequest,
    spec: InstrumentSpec | None = None,
) -> int:
    """Resolve `OrderRequest` quantity into Kite integer `quantity` (units/shares)."""
    lot_size = spec.lot_size if spec is not None and spec.lot_size > Decimal("0") else Decimal("1")
    qty = request.quantity
    if qty <= Decimal("0"):
        raise ContractError("[ZERODHA] Order quantity must be > 0")

    if request.quantity_unit == "lots":
        if qty != qty.to_integral_value():
            raise ContractError(f"[ZERODHA] Lot quantity must be a positive integer, got {qty}")
        shares_dec = qty * lot_size
    else:
        if qty != qty.to_integral_value():
            raise ContractError(f"[ZERODHA] Order quantity must be an integer, got {qty}")
        if (qty % lot_size) != Decimal("0"):
            raise ContractError(
                f"[ZERODHA] Order quantity {qty} is not a multiple of lot_size {lot_size}"
            )
        shares_dec = qty

    if spec is not None and spec.max_qty is not None and shares_dec > spec.max_qty:
        raise ContractError(f"[ZERODHA] Order quantity {shares_dec} exceeds max_qty {spec.max_qty}")
    return int(shares_dec)


def derive_zerodha_order_tag(
    client_order_id: str | None,
    *,
    explicit_tag: str | None = None,
) -> str:
    """Produce a valid Kite Connect v3 `tag` (1..20 alphanumeric/`_`/`-` characters)."""
    if explicit_tag is not None and str(explicit_tag).strip():
        cleaned = str(explicit_tag).strip()
        if len(cleaned) > ZERODHA_MAX_TAG_LEN or not _TAG_RE.match(cleaned):
            raise ContractError(
                "[ZERODHA] venue_extensions['tag'] must be 1..20 alphanumeric/'_'/'-' "
                f"characters, got {explicit_tag!r}"
            )
        return cleaned

    if not client_order_id or not client_order_id.strip():
        return ""
    raw = client_order_id.strip()
    if _TAG_RE.match(raw):
        return raw
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:18].upper()
    return f"ZK{digest}"


def parse_zerodha_fills_cursor(cursor: str | None) -> tuple[int, str]:
    """Parse `<epoch_ms>:<trade_id>` cursor for monotonic trade pagination."""
    if cursor is None or not cursor.strip():
        return (0, "")
    raw = cursor.strip()
    if ":" not in raw:
        raise ContractError(
            f"[ZERODHA] Invalid fills cursor {cursor!r}; expected '<epoch_ms>:<trade_id>'"
        )
    ms_part, tid_part = raw.split(":", 1)
    if not ms_part.isdigit() or not tid_part.strip():
        raise ContractError(
            f"[ZERODHA] Invalid fills cursor {cursor!r}; expected '<epoch_ms>:<trade_id>'"
        )
    return (int(ms_part), tid_part.strip())


def _fill_id_order_key(fid: str) -> tuple[int, int, str]:
    """Total order key over numeric and alphanumeric trade/fill identifiers."""
    if fid.isdigit():
        return (0, int(fid), "")
    return (1, 0, fid)


def is_fill_after_cursor(
    *,
    exec_ms: int,
    fill_id: str,
    cursor_ms: int,
    cursor_fid: str,
) -> bool:
    if not cursor_fid and cursor_ms == 0:
        return True
    if exec_ms > cursor_ms:
        return True
    if exec_ms < cursor_ms:
        return False
    return _fill_id_order_key(fill_id) > _fill_id_order_key(cursor_fid)
