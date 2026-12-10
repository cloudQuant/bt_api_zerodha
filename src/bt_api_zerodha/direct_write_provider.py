"""Single-attempt `DirectWriteProviderPort` for Zerodha Kite Connect v3 (`ZERODHA___STK`).

Enforces L0 write-safety and official Kite Connect v3 / SEBI regulatory invariants:
1. Atomically consumes `WriteAdmissionGrant.consume(expected_generation=...)` ONCE before wire I/O;
   any second reuse raises `WriteAdmissionDeniedError`.
2. Never auto-fills `place_order` responses: official Kite Connect v3 Orders documentation states
   verbatim: `"When an order is successfully placed, the API returns an order_id. The status of the
   order is not known at the moment of placing... Successful placement of an order via the API does
   not imply its successful execution."`
   Newly placed orders return `OrderLifecycleStatus.SUBMITTED` (`filled_quantity=0`), with optional
   idempotent `GET /orders/{order_id}` confirmation when `venue_extensions["confirm_order_history"]`
   is set.
3. Rejects discontinued Bracket Orders (`variety='bo'`), unsupported `post_only`, `FOK`,
   `tag > 20` characters, duplicate `client_order_id` on the same account, and symbol mismatches
   pre-dispatch before entering the wire.
4. Maps `AmbiguousWriteError`, post-wire timeouts/5xx, and Kite `NetworkException`,
   `GeneralException`, and `DataException` to `WriteStatus.EXECUTION_UNKNOWN`
   (`execution_unknown=True`) with ZERO retries!
"""

from __future__ import annotations

import contextlib
import inspect
import json
import threading
from collections import OrderedDict
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

from bt_api_base._compat import Self
from bt_api_base.contracts.errors import (
    AmbiguousWriteError,
    CapabilityNotSupportedError,
    ContractError,
    UnsupportedQuantityConversionError,
    WriteAdmissionDeniedError,
)
from bt_api_base.contracts.models import (
    AmendOrderRequest,
    CancelOrderRequest,
    InstrumentSpec,
    OrderLifecycleStatus,
    OrderRequest,
    OrderSide,
    OrderSnapshot,
    OrderType,
    PositionEffect,
    QuantityUnit,
    TimeInForce,
)
from bt_api_base.contracts.write_safety import (
    NativeOrderIdentity,
    WriteAdmissionGrant,
    WriteOutcome,
    WriteStatus,
)
from bt_api_base.error import UnifiedRateLimitError
from bt_api_base.exceptions import RequestFailedError

from bt_api_zerodha.containers import extract_zerodha_order_row
from bt_api_zerodha.errors import (
    classify_zerodha_error,
    extract_zerodha_error_from_exception,
    is_zerodha_payload_success,
    redact_zerodha_sensitive_data,
)
from bt_api_zerodha.feeds.stock import (
    VALID_KITE_ORDER_TYPES,
    VALID_KITE_ORDER_VARIETIES,
    VALID_KITE_VALIDITIES,
    ZerodhaRequestDataStock,
)
from bt_api_zerodha.normalization import (
    derive_zerodha_order_tag,
    parse_strict_bool,
    parse_strict_int,
    parse_zerodha_timestamp_utc,
    resolve_order_quantity_shares,
    to_decimal,
    validate_zerodha_quantity_unit,
)
from bt_api_zerodha.symbol_codec import ZerodhaSymbolCodec

__all__ = [
    "ZERODHA_MAX_CLIENT_ORDER_ID_LEN",
    "ZERODHA_MAX_TRACKED_ORDERS",
    "ZerodhaDirectWriteProvider",
    "create_zerodha_direct_write_provider",
    "map_zerodha_lifecycle_status",
    "project_zerodha_order_snapshot",
]

ZERODHA_MAX_CLIENT_ORDER_ID_LEN = 128
ZERODHA_MAX_TRACKED_ORDERS = 10_000

_ACTIVE_STATUSES: frozenset[OrderLifecycleStatus] = frozenset(
    {
        OrderLifecycleStatus.SUBMITTED,
        OrderLifecycleStatus.OPEN,
        OrderLifecycleStatus.PARTIALLY_FILLED,
    }
)

_ALLOWED_RAW_WRITES: frozenset[str] = frozenset(
    {
        "place_order",
        "make_order",
        "modify_order",
        "cancel_order",
        "convert_position",
        "place_gtt",
        "modify_gtt",
        "delete_gtt",
    }
)


def _clean_id(raw: object) -> str | None:
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    return text if text and text.lower() != "null" else None


def _parse_positive_decimal_field(raw: Any, *, field_name: str) -> Decimal:
    dec = to_decimal(raw, default=None)
    if dec <= Decimal("0"):
        raise ContractError(f"[ZERODHA] {field_name} must be > 0, got {raw!r}")
    return dec


def map_zerodha_lifecycle_status(
    raw_status: Any,
    *,
    filled_qty: Decimal,
    orig_qty: Decimal,
    is_place_ack: bool = False,
) -> OrderLifecycleStatus:
    """Map Kite Connect v3 `status` string to L0 `OrderLifecycleStatus`."""
    text = str(raw_status or "").strip().upper()
    if is_place_ack and not text:
        return OrderLifecycleStatus.SUBMITTED

    if text in {"CANCELLED", "CANCELED", "CANCELLED AMO"}:
        return OrderLifecycleStatus.CANCELED
    if text in {"COMPLETE", "COMPLETED", "FILLED"}:
        return OrderLifecycleStatus.FILLED
    if text in {"REJECTED", "FAILED"}:
        return OrderLifecycleStatus.REJECTED
    if text == "EXPIRED":
        return OrderLifecycleStatus.EXPIRED
    if text in {
        "PUT ORDER REQ RECEIVED",
        "VALIDATION PENDING",
        "OPEN PENDING",
        "MODIFY VALIDATION PENDING",
        "MODIFY PENDING",
        "AMO REQ RECEIVED",
        "AFTER MARKET ORDER REQ RECEIVED",
        "SUBMITTED",
    }:
        return OrderLifecycleStatus.SUBMITTED
    if text in {"UPDATE", "PARTIALLY FILLED"}:
        if orig_qty > Decimal("0") and filled_qty >= orig_qty:
            return OrderLifecycleStatus.FILLED
        if filled_qty > Decimal("0"):
            return OrderLifecycleStatus.PARTIALLY_FILLED
        return OrderLifecycleStatus.OPEN
    if text in {"OPEN", "TRIGGER PENDING", "CANCEL PENDING", "MODIFIED"}:
        if filled_qty > Decimal("0"):
            if orig_qty > Decimal("0") and filled_qty >= orig_qty:
                return OrderLifecycleStatus.FILLED
            return OrderLifecycleStatus.PARTIALLY_FILLED
        return OrderLifecycleStatus.OPEN
    if text == "UNKNOWN":
        return OrderLifecycleStatus.EXECUTION_UNKNOWN
    return OrderLifecycleStatus.SUBMITTED if is_place_ack else OrderLifecycleStatus.OPEN


def _map_order_type(raw_type: Any, fallback: OrderType | None = None) -> OrderType:
    text = str(raw_type or "").strip().upper()
    if text == "LIMIT":
        return OrderType.LIMIT
    if text == "MARKET":
        return OrderType.MARKET
    if text in {"SL", "STOP_LIMIT"}:
        return OrderType.STOP_LIMIT
    if text in {"SL-M", "STOP_MARKET"}:
        return OrderType.STOP_MARKET
    return fallback if fallback is not None else OrderType.LIMIT


def project_zerodha_order_snapshot(
    payload: Mapping[str, Any] | list[Any],
    *,
    route: str,
    account_id: str,
    codec: ZerodhaSymbolCodec,
    symbol_fallback: str,
    fallback_order_id: str | None = None,
    client_order_id: str | None = None,
    strategy_id: str | None = None,
    fallback_side: OrderSide = OrderSide.BUY,
    fallback_order_type: OrderType | None = None,
    fallback_qty: Decimal | None = None,
    fallback_quantity_unit: QuantityUnit = "shares",
    fallback_price: Decimal | None = None,
    fallback_filled_qty: Decimal | None = None,
    fallback_avg_fill_price: Decimal | None = None,
    position_effect: PositionEffect = PositionEffect.AUTO,
    force_status: OrderLifecycleStatus | None = None,
    is_place_ack: bool = False,
) -> OrderSnapshot:
    """Project a Kite Connect REST (`POST`/`GET /orders*`) or WS postback into `OrderSnapshot`."""
    row = extract_zerodha_order_row(payload, target_order_id=fallback_order_id)
    exch = str(row.get("exchange") or "").strip().upper()
    tsym = str(row.get("tradingsymbol") or "").strip().upper()

    canon_sym: str | None = None
    if exch and tsym:
        with contextlib.suppress(Exception):
            canon_sym = codec.to_canonical_symbol(f"{exch}:{tsym}")
    if canon_sym is None:
        canon_sym = codec.to_canonical_symbol(symbol_fallback)

    oid = _clean_id(row.get("order_id")) or _clean_id(fallback_order_id) or ""
    exch_oid = _clean_id(row.get("exchange_order_id"))
    tag_val = _clean_id(row.get("tag"))
    if tag_val is None and isinstance(row.get("tags"), list) and row["tags"]:
        tag_val = _clean_id(row["tags"][0])
    eff_coid = client_order_id or tag_val

    side_raw = str(row.get("transaction_type") or "").strip().upper()
    if side_raw == "SELL":
        side = OrderSide.SELL
    elif side_raw == "BUY":
        side = OrderSide.BUY
    else:
        side = fallback_side

    o_type = _map_order_type(row.get("order_type"), fallback_order_type)
    filled_qty = (
        to_decimal(row.get("filled_quantity"), "0")
        if row.get("filled_quantity") not in (None, "")
        else (fallback_filled_qty if fallback_filled_qty is not None else Decimal("0"))
    )
    if row.get("quantity") not in (None, ""):
        orig_qty = to_decimal(row.get("quantity"), "0")
    elif row.get("pending_quantity") not in (None, ""):
        orig_qty = filled_qty + to_decimal(row.get("pending_quantity"), "0")
    else:
        orig_qty = fallback_qty if fallback_qty is not None else Decimal("0")

    price: Decimal | None = None
    if row.get("price") not in (None, ""):
        px_dec = to_decimal(row.get("price"), "0")
        if px_dec > Decimal("0"):
            price = px_dec
    if price is None and fallback_price is not None and fallback_price > Decimal("0"):
        price = fallback_price

    avg_fill_px: Decimal | None = None
    if row.get("average_price") not in (None, ""):
        avg_dec = to_decimal(row.get("average_price"), "0")
        if avg_dec > Decimal("0"):
            avg_fill_px = avg_dec
    if (
        avg_fill_px is None
        and fallback_avg_fill_price is not None
        and fallback_avg_fill_price > Decimal("0")
    ):
        avg_fill_px = fallback_avg_fill_price

    status = (
        force_status
        if force_status is not None
        else map_zerodha_lifecycle_status(
            row.get("status"),
            filled_qty=filled_qty,
            orig_qty=orig_qty,
            is_place_ack=is_place_ack,
        )
    )

    ts_raw = (
        row.get("exchange_update_timestamp")
        or row.get("exchange_timestamp")
        or row.get("order_timestamp")
    )
    updated_at = (
        parse_zerodha_timestamp_utc(ts_raw) if ts_raw not in (None, "") else datetime.now(UTC)
    )

    extensions: dict[str, Any] = {"exchange": "ZERODHA"}
    if exch:
        extensions["kite_exchange"] = exch
    if tsym:
        extensions["tradingsymbol"] = tsym
    if exch_oid:
        extensions["exchange_order_id"] = exch_oid
    if row.get("parent_order_id"):
        extensions["parent_order_id"] = str(row["parent_order_id"]).strip()
    if row.get("variety"):
        extensions["variety"] = str(row["variety"]).strip().lower()
    if row.get("product"):
        extensions["product"] = str(row["product"]).strip().upper()
    if row.get("validity"):
        extensions["validity"] = str(row["validity"]).strip().upper()
    if tag_val:
        extensions["tag"] = tag_val
    if row.get("status_message"):
        extensions["status_message"] = str(row["status_message"]).strip()
    if row.get("guid"):
        extensions["guid"] = str(row["guid"]).strip()

    return OrderSnapshot(
        route=route,
        account_id=account_id,
        symbol=canon_sym,
        order_id=oid,
        client_order_id=eff_coid,
        side=side,
        order_type=o_type,
        status=status,
        quantity=orig_qty,
        filled_quantity=filled_qty,
        quantity_unit=fallback_quantity_unit,
        price=price,
        avg_fill_price=avg_fill_px,
        position_effect=position_effect,
        strategy_id=strategy_id,
        updated_at_utc=updated_at,
        venue_extensions=extensions,
    )


class ZerodhaDirectWriteProvider:
    """Single-attempt Kite Connect v3 writer implementing L0 `DirectWriteProviderPort`."""

    def __init__(
        self,
        feed: ZerodhaRequestDataStock | None = None,
        *,
        route: str = "ZERODHA___STK",
        max_tracked_orders: int = ZERODHA_MAX_TRACKED_ORDERS,
        spec_resolver: Callable[[str], InstrumentSpec | None] | None = None,
    ) -> None:
        self.route = str(route or "ZERODHA___STK").strip().upper()
        self._owns_feed = feed is None
        self._feed = feed if feed is not None else ZerodhaRequestDataStock(exchange_name=self.route)
        self.execution_ids_trading_day_scoped: bool = False
        self._codec = ZerodhaSymbolCodec("STK", token_registry=self._feed.token_registry)
        self._spec_resolver = spec_resolver
        self._lock = threading.RLock()
        self._closed = False
        self._generation = 1
        self._seq = 0
        self._max_tracked_orders = max(16, int(max_tracked_orders))
        self._order_id_by_coid: OrderedDict[str, str] = OrderedDict()
        self._order_id_by_acct_coid: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._order_id_by_tag: OrderedDict[tuple[str, str], str] = OrderedDict()
        self._tag_by_order_id: OrderedDict[str, tuple[str, str]] = OrderedDict()
        self._coid_by_order_id: OrderedDict[str, str] = OrderedDict()
        self._strategy_by_order_id: OrderedDict[str, str | None] = OrderedDict()
        self._last_order_by_id: OrderedDict[str, OrderSnapshot] = OrderedDict()

    @property
    def feed(self) -> ZerodhaRequestDataStock:
        return self._feed

    @property
    def is_closed(self) -> bool:
        with self._lock:
            return self._closed

    def _ensure_open(self) -> None:
        with self._lock:
            if self._closed:
                raise ContractError(f"[{self.route}] ZerodhaDirectWriteProvider is already closed")

    def close(self, *, disconnect_feed: bool | None = None) -> None:
        """Close the direct write provider (and owned feed when created internally)."""
        with self._lock:
            if self._closed:
                return
            self._closed = True
            should_disconnect = self._owns_feed if disconnect_feed is None else disconnect_feed
        if should_disconnect:
            self._feed.disconnect()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.close()

    def current_session_generation(self) -> int:
        with self._lock:
            return self._generation

    def bump_session_generation(self) -> int:
        with self._lock:
            self._generation += 1
            return self._generation

    def reserve_native_identity(
        self,
        *,
        account_id: str,
        client_order_id: str | None = None,
    ) -> NativeOrderIdentity:
        self._ensure_open()
        with self._lock:
            self._seq += 1
            coid = client_order_id or f"ZK{self._seq:08d}"
            return NativeOrderIdentity(
                route=self.route,
                account_id=account_id,
                client_order_id=coid,
                execution_ids_trading_day_scoped=False,
            )

    def lookup_venue_order_id(
        self,
        identifier: str,
        *,
        account_id: str | None = None,
    ) -> str | None:
        with self._lock:
            tracked = self._last_order_by_id.get(identifier)
            if tracked is not None:
                if account_id is not None and tracked.account_id != account_id:
                    return None
                return identifier
            if account_id is not None:
                found = self._order_id_by_acct_coid.get((account_id, identifier))
                if found is not None:
                    return found
                with contextlib.suppress(ContractError):
                    tag = derive_zerodha_order_tag(identifier)
                    if tag:
                        return self._order_id_by_tag.get((account_id, tag))
                return None
            return self._order_id_by_coid.get(identifier)

    def lookup_client_order_id(
        self,
        venue_order_id: str,
        *,
        tag: str | None = None,
        account_id: str | None = None,
    ) -> str | None:
        oid_key = str(venue_order_id or "").strip()
        with self._lock:
            if oid_key:
                tracked = self._last_order_by_id.get(oid_key)
                if (
                    tracked is not None
                    and account_id is not None
                    and tracked.account_id != account_id
                ):
                    return None
                coid = self._coid_by_order_id.get(oid_key)
                if coid is not None:
                    return coid
            if tag and account_id:
                oid_by_tag = self._order_id_by_tag.get((account_id, tag))
                if oid_by_tag is not None and (not oid_key or oid_by_tag == oid_key):
                    return self._coid_by_order_id.get(oid_by_tag)
            return tag

    def lookup_strategy_id(
        self,
        venue_order_id: str,
        *,
        account_id: str | None = None,
    ) -> str | None:
        with self._lock:
            if account_id is not None:
                tracked = self._last_order_by_id.get(venue_order_id)
                if tracked is not None and tracked.account_id != account_id:
                    return None
            return self._strategy_by_order_id.get(venue_order_id)

    def lookup_tracked_order(
        self,
        *,
        order_id: str | None = None,
        client_order_id: str | None = None,
        account_id: str | None = None,
    ) -> OrderSnapshot | None:
        oid_clean = _clean_id(order_id)
        with self._lock:
            found: OrderSnapshot | None = None
            if oid_clean is not None:
                found = self._last_order_by_id.get(oid_clean)
            elif client_order_id:
                oid = self.lookup_venue_order_id(client_order_id, account_id=account_id)
                if oid is not None:
                    found = self._last_order_by_id.get(oid)
            if found is not None and account_id is not None and found.account_id != account_id:
                return None
            return found

    def _record_tracked_order(
        self,
        *,
        oid_str: str,
        coid_str: str,
        tag_str: str,
        snap: OrderSnapshot,
        strategy_id: str | None,
    ) -> None:
        acct_key = (snap.account_id, coid_str)
        with self._lock:
            self._order_id_by_coid[coid_str] = oid_str
            self._order_id_by_coid.move_to_end(coid_str)
            self._order_id_by_acct_coid[acct_key] = oid_str
            self._order_id_by_acct_coid.move_to_end(acct_key)
            if tag_str:
                prev_tag_key = self._tag_by_order_id.get(oid_str)
                tag_key = (snap.account_id, tag_str)
                if (
                    prev_tag_key is not None
                    and prev_tag_key != tag_key
                    and self._order_id_by_tag.get(prev_tag_key) == oid_str
                ):
                    self._order_id_by_tag.pop(prev_tag_key, None)
                existing_tag_oid = self._order_id_by_tag.get(tag_key)
                existing_tag_coid = (
                    self._coid_by_order_id.get(existing_tag_oid)
                    if existing_tag_oid is not None
                    else None
                )
                preserve_existing_hashed_owner = (
                    existing_tag_oid is not None
                    and existing_tag_oid != oid_str
                    and existing_tag_coid is not None
                    and existing_tag_coid != tag_str
                    and coid_str == tag_str
                )
                if not preserve_existing_hashed_owner:
                    self._order_id_by_tag[tag_key] = oid_str
                    self._order_id_by_tag.move_to_end(tag_key)
                self._tag_by_order_id[oid_str] = tag_key
                self._tag_by_order_id.move_to_end(oid_str)
            self._coid_by_order_id[oid_str] = coid_str
            self._coid_by_order_id.move_to_end(oid_str)
            self._last_order_by_id[oid_str] = snap
            self._last_order_by_id.move_to_end(oid_str)
            if strategy_id is not None:
                self._strategy_by_order_id[oid_str] = strategy_id
                self._strategy_by_order_id.move_to_end(oid_str)

            while len(self._coid_by_order_id) > self._max_tracked_orders:
                evict_oid = next(
                    (
                        cand
                        for cand in self._coid_by_order_id
                        if (s := self._last_order_by_id.get(cand)) is None
                        or s.status not in _ACTIVE_STATUSES
                    ),
                    None,
                )
                if evict_oid is not None:
                    evicted_oid = evict_oid
                    evicted_coid = self._coid_by_order_id.pop(evicted_oid)
                else:
                    evicted_oid, evicted_coid = self._coid_by_order_id.popitem(last=False)
                evicted_snap = self._last_order_by_id.pop(evicted_oid, None)
                self._strategy_by_order_id.pop(evicted_oid, None)
                evicted_tag_key = self._tag_by_order_id.pop(evicted_oid, None)
                if (
                    evicted_tag_key is not None
                    and self._order_id_by_tag.get(evicted_tag_key) == evicted_oid
                ):
                    self._order_id_by_tag.pop(evicted_tag_key, None)
                if self._order_id_by_coid.get(evicted_coid) == evicted_oid:
                    self._order_id_by_coid.pop(evicted_coid, None)
                if evicted_snap is not None:
                    ev_acct = (evicted_snap.account_id, evicted_coid)
                    if self._order_id_by_acct_coid.get(ev_acct) == evicted_oid:
                        self._order_id_by_acct_coid.pop(ev_acct, None)
                    snap_tag = str(evicted_snap.venue_extensions.get("tag") or "").strip()
                    if snap_tag:
                        ev_tag_key = (evicted_snap.account_id, snap_tag)
                        if self._order_id_by_tag.get(ev_tag_key) == evicted_oid:
                            self._order_id_by_tag.pop(ev_tag_key, None)

            while len(self._order_id_by_tag) > self._max_tracked_orders:
                self._order_id_by_tag.popitem(last=False)

    def _redact(self, msg: object) -> str:
        return redact_zerodha_sensitive_data(str(msg), self._feed.credential_binding)

    def _reject(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        code: str,
        message: object,
    ) -> WriteOutcome:
        return WriteOutcome(
            status=WriteStatus.DEFINITE_REJECT,
            intent_id=grant.intent_id,
            route=self.route,
            native_identity=native_id,
            error_code=code,
            error_message=self._redact(message),
        )

    def _unknown(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        code: str,
        message: object,
    ) -> WriteOutcome:
        return WriteOutcome(
            status=WriteStatus.EXECUTION_UNKNOWN,
            intent_id=grant.intent_id,
            route=self.route,
            native_identity=native_id,
            error_code=code,
            error_message=self._redact(message),
            execution_unknown=True,
        )

    def _classify_exception(
        self,
        exc: Exception,
        *,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
    ) -> WriteOutcome:
        if isinstance(exc, WriteAdmissionDeniedError):
            raise exc
        if isinstance(exc, AmbiguousWriteError):
            return self._unknown(grant, native_id, "EXECUTION_UNKNOWN", exc)
        if isinstance(exc, UnifiedRateLimitError):
            return self._reject(grant, native_id, "KITE_RATE_LIMIT", exc)
        if isinstance(exc, RequestFailedError):
            extracted = extract_zerodha_error_from_exception(
                exc, binding=self._feed.credential_binding
            )
            if extracted is not None:
                if extracted.execution_unknown:
                    return self._unknown(grant, native_id, extracted.error_type, extracted.message)
                return self._reject(grant, native_id, extracted.error_type, extracted.message)
            sc = getattr(exc, "status_code", None)
            if sc is not None and (int(sc) >= 500 or int(sc) == 408):
                return self._unknown(grant, native_id, f"HTTP_{sc}", exc)
            return self._reject(
                grant,
                native_id,
                f"HTTP_{sc}" if sc else "WRITE_NOT_SENT",
                exc,
            )
        return self._unknown(grant, native_id, type(exc).__name__, exc)

    def _classify_payload(
        self,
        resp: Any,
        *,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
    ) -> tuple[Mapping[str, Any] | None, WriteOutcome | None]:
        payload = resp.get_input_data() if hasattr(resp, "get_input_data") else resp
        if not isinstance(payload, Mapping):
            return None, self._unknown(
                grant,
                native_id,
                "MALFORMED_WRITE_RESPONSE",
                "Non-mapping JSON payload returned by Kite Connect write endpoint",
            )
        if not is_zerodha_payload_success(payload):
            classified = classify_zerodha_error(payload, binding=self._feed.credential_binding)
            if classified is not None and classified.definite_reject:
                return None, self._reject(
                    grant, native_id, classified.error_type, classified.message
                )
            return None, self._unknown(
                grant,
                native_id,
                classified.error_type if classified else "EXECUTION_UNKNOWN",
                classified.message if classified else "Unconfirmed Kite Connect write response",
            )
        return payload, None

    def _precheck(
        self,
        grant: WriteAdmissionGrant,
        operation: str,
        request: object,
    ) -> None:
        self._ensure_open()
        if grant.route != self.route:
            raise WriteAdmissionDeniedError(
                f"[{self.route}] WriteAdmissionGrant route mismatch: {grant.route!r}"
            )
        if not self._feed.is_connected():
            raise WriteAdmissionDeniedError(
                f"[{self.route}] Zerodha feed is disconnected; cannot execute {operation!r}"
            )
        if not self._feed.has_credentials():
            raise WriteAdmissionDeniedError(
                f"[{self.route}] Missing or expired Kite Connect session credentials "
                f"(daily 06:00 IST flush) for {operation!r}"
            )
        if operation in {"cancel_all", "cancel_all_orders"}:
            raise CapabilityNotSupportedError(
                "[ZERODHA___STK] Official Kite Connect v3 provides no bulk cancel_all endpoint"
            )
        if operation == "place_order":
            if not isinstance(request, OrderRequest):
                raise ContractError(f"[{self.route}] place_order requires OrderRequest")
            if request.time_in_force == TimeInForce.FOK:
                raise CapabilityNotSupportedError(
                    "[ZERODHA___STK] Kite Connect validity supports DAY, IOC, and TTL only (no FOK)"
                )
            return
        if operation == "cancel_order":
            if not isinstance(request, CancelOrderRequest):
                raise ContractError(f"[{self.route}] cancel_order requires CancelOrderRequest")
            return
        if operation == "amend_order":
            if not isinstance(request, AmendOrderRequest):
                raise ContractError(f"[{self.route}] amend_order requires AmendOrderRequest")
            return
        if operation.startswith("raw:"):
            raw_method = operation[4:].strip()
            if raw_method not in _ALLOWED_RAW_WRITES:
                raise CapabilityNotSupportedError(
                    f"[{self.route}] Unsupported Kite Connect raw write method {raw_method!r}"
                )
            return
        raise CapabilityNotSupportedError(
            f"[{self.route}] Unsupported Kite Connect write operation {operation!r}"
        )

    def send_single_write(
        self,
        grant: WriteAdmissionGrant,
        operation: str,
        request: object,
    ) -> WriteOutcome:
        self._precheck(grant, operation, request)
        native_id = grant.consume(expected_generation=self.current_session_generation())

        if len(native_id.client_order_id) > ZERODHA_MAX_CLIENT_ORDER_ID_LEN:
            return self._reject(
                grant,
                native_id,
                "CLIENT_ORDER_ID_TOO_LONG",
                f"client_order_id exceeds {ZERODHA_MAX_CLIENT_ORDER_ID_LEN} characters",
            )

        if operation == "place_order" and isinstance(request, OrderRequest):
            return self._send_place_order(grant, native_id, request)
        if operation == "cancel_order" and isinstance(request, CancelOrderRequest):
            return self._send_cancel_order(grant, native_id, request)
        if operation == "amend_order" and isinstance(request, AmendOrderRequest):
            return self._send_amend_order(grant, native_id, request)
        if operation.startswith("raw:"):
            return self._send_raw_write(grant, native_id, operation[4:].strip(), request)

        raise CapabilityNotSupportedError(
            f"[{self.route}] Unsupported Kite Connect write operation {operation!r}"
        )

    @staticmethod
    def _validate_price_against_spec(
        price: Decimal | None,
        stop_price: Decimal | None,
        spec: InstrumentSpec | None,
    ) -> tuple[str, str] | None:
        if spec is None or spec.tick_size <= Decimal("0"):
            return None
        if price is not None and (price % spec.tick_size) != Decimal("0"):
            return (
                "InputException",
                f"Order price {price} is not aligned to tick_size {spec.tick_size}",
            )
        if stop_price is not None and (stop_price % spec.tick_size) != Decimal("0"):
            return (
                "InputException",
                f"Trigger price {stop_price} is not aligned to tick_size {spec.tick_size}",
            )
        return None

    def _send_place_order(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        request: OrderRequest,
    ) -> WriteOutcome:
        ext = request.venue_extensions
        if request.post_only or request.order_type == OrderType.POST_ONLY:
            return self._reject(
                grant,
                native_id,
                "UNSUPPORTED_ORDER_TYPE",
                "[ZERODHA___STK] Zerodha Kite Connect v3 does not support post_only orders",
            )

        variety = str(ext.get("variety") or "regular").strip().lower()
        product = str(ext.get("product") or "MIS").strip().upper()
        if variety == "bo" or product == "BO":
            return self._reject(
                grant,
                native_id,
                "InputException",
                "Bracket Order (BO) was discontinued on Kite Connect v3; use GTT two-leg OCO",
            )
        if variety not in VALID_KITE_ORDER_VARIETIES:
            return self._reject(
                grant,
                native_id,
                "InputException",
                f"Unsupported Kite order variety {variety!r}",
            )

        try:
            validate_zerodha_quantity_unit(self.route, request)
            canon_sym = self._codec.to_canonical_symbol(request.symbol)
        except (UnsupportedQuantityConversionError, ContractError) as exc:
            return self._reject(grant, native_id, "InputException", exc)

        spec = self._spec_resolver(canon_sym) if self._spec_resolver is not None else None
        try:
            shares_int = resolve_order_quantity_shares(request, spec)
            coid = request.client_order_id or native_id.client_order_id
            explicit_tag = str(ext.get("tag")).strip() if ext.get("tag") is not None else None
            tag_str = derive_zerodha_order_tag(coid, explicit_tag=explicit_tag)
        except ContractError as exc:
            return self._reject(grant, native_id, "InputException", exc)

        with self._lock:
            existing_oid = self._order_id_by_acct_coid.get((native_id.account_id, coid))
        if existing_oid is not None:
            return self._reject(
                grant,
                native_id,
                "DUPLICATE_CLIENT_ORDER_ID",
                f"Duplicate client_order_id {coid!r} on account {native_id.account_id!r} "
                f"(already tracked as order_id={existing_oid!r})",
            )

        try:
            if request.stop_price is not None and request.stop_price <= Decimal("0"):
                raise ContractError(f"[ZERODHA] stop_price must be > 0, got {request.stop_price!r}")
            ext_trig_px = (
                _parse_positive_decimal_field(ext["trigger_price"], field_name="trigger_price")
                if ext.get("trigger_price") is not None
                else None
            )
        except ContractError as exc:
            return self._reject(grant, native_id, "InputException", exc)

        trig_px = request.stop_price if request.stop_price is not None else ext_trig_px
        px_err = self._validate_price_against_spec(request.price, trig_px, spec)
        if px_err is not None:
            return self._reject(grant, native_id, px_err[0], px_err[1])

        if request.order_type == OrderType.STOP_LIMIT:
            kite_otype = "SL"
            if request.price is None or request.price <= Decimal("0"):
                return self._reject(
                    grant,
                    native_id,
                    "InputException",
                    "Kite SL (Stoploss-Limit) order requires price > 0",
                )
            if trig_px is None or trig_px <= Decimal("0"):
                return self._reject(
                    grant,
                    native_id,
                    "InputException",
                    "Kite SL (Stoploss-Limit) order requires stop_price / trigger_price > 0",
                )
        elif request.order_type == OrderType.STOP_MARKET:
            kite_otype = "SL-M"
            if trig_px is None or trig_px <= Decimal("0"):
                return self._reject(
                    grant,
                    native_id,
                    "InputException",
                    "Kite SL-M (Stoploss-Market) order requires stop_price / trigger_price > 0",
                )
        elif request.order_type == OrderType.MARKET:
            kite_otype = "MARKET"
        else:
            kite_otype = "LIMIT"
            if request.price is None or request.price <= Decimal("0"):
                return self._reject(
                    grant,
                    native_id,
                    "InputException",
                    "Kite LIMIT order requires price > 0",
                )

        validity = (
            str(ext.get("validity")).strip().upper()
            if ext.get("validity") is not None and str(ext.get("validity")).strip()
            else ("IOC" if request.time_in_force == TimeInForce.IOC else "DAY")
        )
        try:
            if validity not in VALID_KITE_VALIDITIES:
                raise ContractError(f"[ZERODHA] Invalid Kite validity {validity!r}")
            val_ttl = (
                parse_strict_int(ext["validity_ttl"], field_name="validity_ttl", min_value=1)
                if ext.get("validity_ttl") is not None
                else None
            )
            if validity == "TTL" and val_ttl is None:
                raise ContractError(
                    "[ZERODHA] validity='TTL' requires positive integer validity_ttl"
                )
            mkt_prot = (
                parse_strict_int(ext["market_protection"], field_name="market_protection")
                if ext.get("market_protection") is not None
                else None
            )
            autoslice = (
                parse_strict_bool(ext["autoslice"], field_name="autoslice")
                if ext.get("autoslice") is not None
                else None
            )
            disc_qty = (
                parse_strict_int(
                    ext["disclosed_quantity"],
                    field_name="disclosed_quantity",
                    min_value=0,
                    max_value=shares_int,
                )
                if ext.get("disclosed_quantity") is not None
                else None
            )
            ice_legs = (
                parse_strict_int(
                    ext["iceberg_legs"],
                    field_name="iceberg_legs",
                    min_value=2,
                    max_value=10,
                )
                if ext.get("iceberg_legs") is not None
                else None
            )
            ice_qty = (
                parse_strict_int(
                    ext["iceberg_quantity"],
                    field_name="iceberg_quantity",
                    min_value=1,
                )
                if ext.get("iceberg_quantity") is not None
                else None
            )
            if ice_qty is not None and ice_qty >= shares_int:
                raise ContractError(
                    f"[ZERODHA] iceberg_quantity ({ice_qty}) must be < "
                    f"total quantity ({shares_int})"
                )
            if variety == "iceberg" and (ice_legs is None or ice_qty is None):
                raise ContractError(
                    "[ZERODHA] variety='iceberg' requires iceberg_legs (2..10) and "
                    "0 < iceberg_quantity < quantity"
                )
        except ContractError as exc:
            return self._reject(grant, native_id, "InputException", exc)

        with self._feed.track_wire_entry() as wire_state:
            try:
                resp = self._feed.place_order(
                    symbol=canon_sym,
                    side=request.side.value,
                    quantity=shares_int,
                    order_type=kite_otype,
                    product=product,
                    variety=variety,
                    price=request.price,
                    trigger_price=trig_px,
                    validity=validity,
                    validity_ttl=val_ttl,
                    disclosed_quantity=disc_qty,
                    tag=tag_str or None,
                    market_protection=mkt_prot,
                    autoslice=autoslice,
                    iceberg_legs=ice_legs,
                    iceberg_quantity=ice_qty,
                    auction_number=(
                        str(ext["auction_number"])
                        if ext.get("auction_number") is not None
                        else None
                    ),
                    client_order_id=coid,
                )
            except (WriteAdmissionDeniedError, CapabilityNotSupportedError):
                raise
            except AmbiguousWriteError as amb_exc:
                return self._classify_exception(amb_exc, grant=grant, native_id=native_id)
            except (TypeError, ValueError, ContractError) as val_exc:
                if wire_state.entered:
                    return self._classify_exception(val_exc, grant=grant, native_id=native_id)
                return self._reject(grant, native_id, "InputException", val_exc)
            except Exception as exc:
                return self._classify_exception(exc, grant=grant, native_id=native_id)

        payload, err_out = self._classify_payload(resp, grant=grant, native_id=native_id)
        if err_out is not None or payload is None:
            return (
                err_out
                if err_out is not None
                else self._unknown(grant, native_id, "MALFORMED_WRITE_RESPONSE", "Empty payload")
            )

        raw_d = payload.get("data")
        data: Mapping[str, Any] = raw_d if isinstance(raw_d, Mapping) else {}
        oid = _clean_id(data.get("order_id"))
        if oid is None:
            return self._unknown(
                grant,
                native_id,
                "MISSING_ORDER_ID",
                "Kite Connect place_order response omitted data.order_id",
            )

        # CRITICAL: Order status at place_order time is SUBMITTED, never fake FILLED!
        eff_qty = Decimal(shares_int) if request.quantity_unit != "lots" else request.quantity
        snap = project_zerodha_order_snapshot(
            payload,
            route=self.route,
            account_id=native_id.account_id,
            codec=self._codec,
            symbol_fallback=canon_sym,
            fallback_order_id=oid,
            client_order_id=coid,
            strategy_id=request.strategy_id,
            fallback_side=request.side,
            fallback_order_type=request.order_type,
            fallback_qty=eff_qty,
            fallback_quantity_unit=request.quantity_unit,
            fallback_price=request.price,
            fallback_filled_qty=Decimal("0"),
            position_effect=request.position_effect,
            force_status=OrderLifecycleStatus.SUBMITTED,
            is_place_ack=True,
        )

        # Optional idempotent order-history read confirmation (never re-sends POST /orders/*)
        confirm_hist = (
            parse_strict_bool(ext["confirm_order_history"], field_name="confirm_order_history")
            if ext.get("confirm_order_history") is not None
            else False
        )
        if confirm_hist:
            with contextlib.suppress(Exception):
                hist_raw = self._feed.get_order_history(oid).get_input_data()
                if isinstance(hist_raw, Mapping) and is_zerodha_payload_success(hist_raw):
                    snap = project_zerodha_order_snapshot(
                        hist_raw,
                        route=self.route,
                        account_id=native_id.account_id,
                        codec=self._codec,
                        symbol_fallback=canon_sym,
                        fallback_order_id=oid,
                        client_order_id=coid,
                        strategy_id=request.strategy_id,
                        fallback_side=request.side,
                        fallback_order_type=request.order_type,
                        fallback_qty=eff_qty,
                        fallback_quantity_unit=request.quantity_unit,
                        fallback_price=request.price,
                        position_effect=request.position_effect,
                    )

        self._record_tracked_order(
            oid_str=oid,
            coid_str=coid,
            tag_str=tag_str,
            snap=snap,
            strategy_id=request.strategy_id,
        )
        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.route,
            native_identity=native_id,
            order=snap,
        )

    def _send_amend_order(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        request: AmendOrderRequest,
    ) -> WriteOutcome:
        raw_oid = _clean_id(request.order_id)
        if raw_oid is not None:
            with self._lock:
                raw_owner = self._last_order_by_id.get(raw_oid)
            if raw_owner is not None and raw_owner.account_id != native_id.account_id:
                return self._reject(
                    grant,
                    native_id,
                    "ORDER_ACCOUNT_MISMATCH",
                    f"Order {raw_oid!r} belongs to account {raw_owner.account_id!r}, "
                    f"not {native_id.account_id!r}",
                )
        target_oid = (
            self.lookup_venue_order_id(raw_oid, account_id=native_id.account_id) or raw_oid
            if raw_oid
            else (
                self.lookup_venue_order_id(request.client_order_id, account_id=native_id.account_id)
                if request.client_order_id
                else None
            )
        )
        if target_oid is None:
            return self._reject(
                grant,
                native_id,
                "OrderException",
                "Kite Connect modify_order requires order_id (or tracked client_order_id)",
            )
        with self._lock:
            tracked_owner = self._last_order_by_id.get(target_oid)
        if tracked_owner is not None and tracked_owner.account_id != native_id.account_id:
            return self._reject(
                grant,
                native_id,
                "ORDER_ACCOUNT_MISMATCH",
                f"Order {target_oid!r} belongs to account {tracked_owner.account_id!r}, "
                f"not {native_id.account_id!r}",
            )

        try:
            canon_sym = self._codec.to_canonical_symbol(request.symbol)
        except ContractError as exc:
            return self._reject(grant, native_id, "InputException", exc)

        prior = self.lookup_tracked_order(
            order_id=target_oid,
            client_order_id=request.client_order_id,
            account_id=native_id.account_id,
        )
        if prior is not None and canon_sym != prior.symbol:
            return self._reject(
                grant,
                native_id,
                "ORDER_SYMBOL_MISMATCH",
                f"Amend symbol {canon_sym!r} != tracked order symbol {prior.symbol!r}",
            )

        ext = request.venue_extensions
        spec = self._spec_resolver(canon_sym) if self._spec_resolver is not None else None

        eff_price = (
            request.new_price
            if request.new_price is not None
            else (prior.price if prior is not None else None)
        )
        eff_qty = (
            request.new_quantity
            if request.new_quantity is not None
            else (prior.quantity if prior is not None else None)
        )

        lot_size = (
            spec.lot_size if spec is not None and spec.lot_size > Decimal("0") else Decimal("1")
        )
        q_unit: QuantityUnit = (
            request.quantity_unit
            if request.quantity_unit is not None
            else (prior.quantity_unit if prior is not None else "shares")
        )

        if request.new_price is not None and request.new_price <= Decimal("0"):
            return self._reject(
                grant,
                native_id,
                "InputException",
                f"Amended price must be > 0, got {request.new_price}",
            )

        shares_int: int | None = None
        if request.new_quantity is not None:
            if request.new_quantity <= Decimal("0") or (
                request.new_quantity != request.new_quantity.to_integral_value()
            ):
                return self._reject(
                    grant,
                    native_id,
                    "InputException",
                    f"Amended quantity must be a positive integer, got {request.new_quantity}",
                )
            if q_unit == "lots":
                shares_int = int(request.new_quantity * lot_size)
            else:
                if (request.new_quantity % lot_size) != Decimal("0"):
                    return self._reject(
                        grant,
                        native_id,
                        "InputException",
                        f"Amended quantity {request.new_quantity} is not a multiple of {lot_size}",
                    )
                shares_int = int(request.new_quantity)
            if spec is not None and spec.max_qty is not None and Decimal(shares_int) > spec.max_qty:
                return self._reject(
                    grant,
                    native_id,
                    "InputException",
                    f"Amended quantity {shares_int} exceeds max_qty {spec.max_qty}",
                )
            if prior is not None and prior.filled_quantity > Decimal("0"):
                prior_filled_shares = (
                    int(prior.filled_quantity * lot_size)
                    if prior.quantity_unit == "lots"
                    else int(prior.filled_quantity)
                )
                if shares_int <= prior_filled_shares:
                    return self._reject(
                        grant,
                        native_id,
                        "InputException",
                        f"Amended quantity ({shares_int}) must exceed already filled quantity "
                        f"({prior_filled_shares})",
                    )

        variety = (
            str(
                ext.get("variety")
                or (prior.venue_extensions.get("variety") if prior else "")
                or "regular"
            )
            .strip()
            .lower()
        )
        if variety not in VALID_KITE_ORDER_VARIETIES:
            return self._reject(
                grant,
                native_id,
                "InputException",
                f"Unsupported Kite order variety {variety!r}",
            )

        try:
            new_trig_px = (
                _parse_positive_decimal_field(
                    ext["new_trigger_price"], field_name="new_trigger_price"
                )
                if ext.get("new_trigger_price") is not None
                else None
            )
            new_ot = (
                str(ext["new_order_type"]).strip().upper()
                if ext.get("new_order_type") is not None and str(ext["new_order_type"]).strip()
                else None
            )
            if new_ot is not None and new_ot not in VALID_KITE_ORDER_TYPES:
                raise ContractError(f"[ZERODHA] Invalid Kite order_type {new_ot!r}")
            amend_val = (
                str(ext["validity"]).strip().upper()
                if ext.get("validity") is not None and str(ext["validity"]).strip()
                else None
            )
            if amend_val is not None and amend_val not in VALID_KITE_VALIDITIES:
                raise ContractError(f"[ZERODHA] Invalid Kite validity {amend_val!r}")
            val_ttl_amend = (
                parse_strict_int(ext["validity_ttl"], field_name="validity_ttl", min_value=1)
                if ext.get("validity_ttl") is not None
                else None
            )
            if amend_val == "TTL" and val_ttl_amend is None:
                raise ContractError(
                    "[ZERODHA] validity='TTL' requires positive integer validity_ttl"
                )
            eff_max_disc_shares: int | None = shares_int
            if eff_max_disc_shares is None and prior is not None and prior.quantity > Decimal("0"):
                eff_max_disc_shares = (
                    int(prior.quantity * lot_size)
                    if prior.quantity_unit == "lots"
                    else int(prior.quantity)
                )
            disc_amend = (
                parse_strict_int(
                    ext["new_disclosed_quantity"],
                    field_name="new_disclosed_quantity",
                    min_value=0,
                    max_value=eff_max_disc_shares,
                )
                if ext.get("new_disclosed_quantity") is not None
                else None
            )
        except ContractError as exc:
            return self._reject(grant, native_id, "InputException", exc)

        px_err = self._validate_price_against_spec(request.new_price, new_trig_px, spec)
        if px_err is not None:
            return self._reject(grant, native_id, px_err[0], px_err[1])

        with self._feed.track_wire_entry() as wire_state:
            try:
                resp = self._feed.modify_order(
                    order_id=target_oid,
                    variety=variety,
                    quantity=shares_int,
                    price=request.new_price,
                    order_type=new_ot,
                    trigger_price=new_trig_px,
                    validity=amend_val,
                    validity_ttl=val_ttl_amend,
                    disclosed_quantity=disc_amend,
                    parent_order_id=(
                        str(ext["parent_order_id"]).strip() if ext.get("parent_order_id") else None
                    ),
                    symbol=canon_sym,
                )
            except (WriteAdmissionDeniedError, CapabilityNotSupportedError):
                raise
            except AmbiguousWriteError as amb_exc:
                return self._classify_exception(amb_exc, grant=grant, native_id=native_id)
            except (TypeError, ValueError, ContractError) as val_exc:
                if wire_state.entered:
                    return self._classify_exception(val_exc, grant=grant, native_id=native_id)
                return self._reject(grant, native_id, "InputException", val_exc)
            except Exception as exc:
                return self._classify_exception(exc, grant=grant, native_id=native_id)

        payload, err_out = self._classify_payload(resp, grant=grant, native_id=native_id)
        if err_out is not None or payload is None:
            return (
                err_out
                if err_out is not None
                else self._unknown(grant, native_id, "MALFORMED_WRITE_RESPONSE", "Empty payload")
            )

        coid_out = (
            request.client_order_id
            or (prior.client_order_id if prior is not None else None)
            or self.lookup_client_order_id(target_oid, account_id=native_id.account_id)
        )
        strat_out = (
            request.strategy_id
            or (prior.strategy_id if prior is not None else None)
            or self.lookup_strategy_id(target_oid, account_id=native_id.account_id)
        )
        snap = project_zerodha_order_snapshot(
            payload,
            route=self.route,
            account_id=native_id.account_id,
            codec=self._codec,
            symbol_fallback=canon_sym,
            fallback_order_id=target_oid,
            client_order_id=coid_out,
            strategy_id=strat_out,
            fallback_side=prior.side if prior is not None else OrderSide.BUY,
            fallback_order_type=prior.order_type if prior is not None else OrderType.LIMIT,
            fallback_qty=eff_qty if eff_qty is not None else Decimal("0"),
            fallback_quantity_unit=q_unit,
            fallback_price=eff_price,
            fallback_filled_qty=prior.filled_quantity if prior is not None else Decimal("0"),
            fallback_avg_fill_price=prior.avg_fill_price if prior is not None else None,
            position_effect=prior.position_effect if prior is not None else PositionEffect.AUTO,
            force_status=prior.status if prior is not None else OrderLifecycleStatus.OPEN,
        )
        self._record_tracked_order(
            oid_str=target_oid,
            coid_str=coid_out or native_id.client_order_id,
            tag_str=str(snap.venue_extensions.get("tag") or ""),
            snap=snap,
            strategy_id=strat_out,
        )
        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.route,
            native_identity=native_id,
            order=snap,
        )

    def _send_cancel_order(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        request: CancelOrderRequest,
    ) -> WriteOutcome:
        raw_oid = _clean_id(request.order_id)
        if raw_oid is not None:
            with self._lock:
                raw_owner = self._last_order_by_id.get(raw_oid)
            if raw_owner is not None and raw_owner.account_id != native_id.account_id:
                return self._reject(
                    grant,
                    native_id,
                    "ORDER_ACCOUNT_MISMATCH",
                    f"Order {raw_oid!r} belongs to account {raw_owner.account_id!r}, "
                    f"not {native_id.account_id!r}",
                )
        target_oid = (
            self.lookup_venue_order_id(raw_oid, account_id=native_id.account_id) or raw_oid
            if raw_oid
            else (
                self.lookup_venue_order_id(request.client_order_id, account_id=native_id.account_id)
                if request.client_order_id
                else None
            )
        )
        if target_oid is None:
            return self._reject(
                grant,
                native_id,
                "OrderException",
                "Kite Connect cancel_order requires order_id (or tracked client_order_id)",
            )
        with self._lock:
            tracked_owner = self._last_order_by_id.get(target_oid)
        if tracked_owner is not None and tracked_owner.account_id != native_id.account_id:
            return self._reject(
                grant,
                native_id,
                "ORDER_ACCOUNT_MISMATCH",
                f"Order {target_oid!r} belongs to account {tracked_owner.account_id!r}, "
                f"not {native_id.account_id!r}",
            )

        prior = self.lookup_tracked_order(
            order_id=target_oid,
            client_order_id=request.client_order_id,
            account_id=native_id.account_id,
        )
        if prior is not None and request.symbol and request.symbol.strip():
            try:
                cancel_canon = self._codec.to_canonical_symbol(request.symbol)
            except ContractError as exc:
                return self._reject(grant, native_id, "InputException", exc)
            if cancel_canon != prior.symbol:
                return self._reject(
                    grant,
                    native_id,
                    "ORDER_SYMBOL_MISMATCH",
                    f"Cancel symbol {cancel_canon!r} != tracked order symbol {prior.symbol!r}",
                )

        variety = (
            str(
                request.venue_extensions.get("variety")
                or (prior.venue_extensions.get("variety") if prior else "")
                or "regular"
            )
            .strip()
            .lower()
        )
        parent_oid = request.venue_extensions.get("parent_order_id")

        with self._feed.track_wire_entry() as wire_state:
            try:
                resp = self._feed.cancel_order(
                    request.symbol,
                    target_oid,
                    variety=variety,
                    parent_order_id=parent_oid,
                )
            except (WriteAdmissionDeniedError, CapabilityNotSupportedError):
                raise
            except AmbiguousWriteError as amb_exc:
                return self._classify_exception(amb_exc, grant=grant, native_id=native_id)
            except (TypeError, ValueError, ContractError) as val_exc:
                if wire_state.entered:
                    return self._classify_exception(val_exc, grant=grant, native_id=native_id)
                return self._reject(grant, native_id, "OrderException", val_exc)
            except Exception as exc:
                return self._classify_exception(exc, grant=grant, native_id=native_id)

        payload, err_out = self._classify_payload(resp, grant=grant, native_id=native_id)
        if err_out is not None or payload is None:
            return (
                err_out
                if err_out is not None
                else self._unknown(grant, native_id, "MALFORMED_WRITE_RESPONSE", "Empty payload")
            )

        coid_out = (
            request.client_order_id
            or (prior.client_order_id if prior is not None else None)
            or self.lookup_client_order_id(target_oid, account_id=native_id.account_id)
        )
        strat_out = (
            request.strategy_id
            or (prior.strategy_id if prior is not None else None)
            or self.lookup_strategy_id(target_oid, account_id=native_id.account_id)
        )
        sym_fb = prior.symbol if prior is not None else (request.symbol or "NSE:INFY")
        snap = project_zerodha_order_snapshot(
            payload,
            route=self.route,
            account_id=native_id.account_id,
            codec=self._codec,
            symbol_fallback=sym_fb,
            fallback_order_id=target_oid,
            client_order_id=coid_out,
            strategy_id=strat_out,
            fallback_side=prior.side if prior is not None else OrderSide.BUY,
            fallback_order_type=prior.order_type if prior is not None else OrderType.LIMIT,
            fallback_qty=prior.quantity if prior is not None else Decimal("0"),
            fallback_quantity_unit=prior.quantity_unit if prior is not None else "shares",
            fallback_price=prior.price if prior is not None else None,
            fallback_filled_qty=prior.filled_quantity if prior is not None else Decimal("0"),
            fallback_avg_fill_price=prior.avg_fill_price if prior is not None else None,
            position_effect=prior.position_effect if prior is not None else PositionEffect.AUTO,
            force_status=OrderLifecycleStatus.CANCELED,
        )
        self._record_tracked_order(
            oid_str=target_oid,
            coid_str=coid_out or native_id.client_order_id,
            tag_str=str(snap.venue_extensions.get("tag") or ""),
            snap=snap,
            strategy_id=strat_out,
        )
        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.route,
            native_identity=native_id,
            order=snap,
        )

    def _send_raw_write(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        raw_method: str,
        request: object,
    ) -> WriteOutcome:
        target_fn = getattr(self._feed, raw_method, None)
        if not callable(target_fn):
            raise CapabilityNotSupportedError(
                f"[{self.route}] Raw write method {raw_method!r} is not available"
            )
        call_args: tuple[Any, ...] = ()
        call_kwargs: dict[str, Any] = {}
        if isinstance(request, tuple) and len(request) == 3:
            _name, raw_args, raw_kwargs = request
            if not isinstance(raw_args, tuple | list) or not isinstance(raw_kwargs, Mapping):
                return self._reject(
                    grant, native_id, "INVALID_RAW_WRITE_REQUEST", "Malformed 3-tuple envelope"
                )
            call_args = tuple(raw_args)
            call_kwargs = {str(k): v for k, v in raw_kwargs.items()}
        elif isinstance(request, tuple) and len(request) == 2:
            raw_args, raw_kwargs = request
            if not isinstance(raw_args, tuple | list) or not isinstance(raw_kwargs, Mapping):
                return self._reject(
                    grant, native_id, "INVALID_RAW_WRITE_REQUEST", "Malformed 2-tuple envelope"
                )
            call_args = tuple(raw_args)
            call_kwargs = {str(k): v for k, v in raw_kwargs.items()}
        elif isinstance(request, Mapping):
            call_kwargs = {str(k): v for k, v in request.items()}
        elif request is not None:
            return self._reject(
                grant, native_id, "INVALID_RAW_WRITE_REQUEST", "Unsupported raw request type"
            )

        try:
            inspect.signature(target_fn).bind(*call_args, **call_kwargs)
        except TypeError as sig_exc:
            return self._reject(grant, native_id, "INVALID_RAW_WRITE_REQUEST", sig_exc)

        with self._feed.track_wire_entry() as wire_state:
            try:
                resp = target_fn(*call_args, **call_kwargs)
            except (WriteAdmissionDeniedError, CapabilityNotSupportedError):
                raise
            except AmbiguousWriteError as amb_exc:
                return self._classify_exception(amb_exc, grant=grant, native_id=native_id)
            except (json.JSONDecodeError, UnicodeError) as dec_exc:
                if wire_state.entered:
                    return self._unknown(grant, native_id, "MALFORMED_WRITE_RESPONSE", dec_exc)
                return self._reject(grant, native_id, "INVALID_RAW_WRITE_REQUEST", dec_exc)
            except (TypeError, ValueError, ContractError) as val_exc:
                if wire_state.entered:
                    return self._classify_exception(val_exc, grant=grant, native_id=native_id)
                return self._reject(grant, native_id, "INVALID_RAW_WRITE_REQUEST", val_exc)
            except Exception as exc:
                return self._classify_exception(exc, grant=grant, native_id=native_id)

        payload, err_out = self._classify_payload(resp, grant=grant, native_id=native_id)
        if err_out is not None or payload is None:
            return (
                err_out
                if err_out is not None
                else self._unknown(grant, native_id, "MALFORMED_WRITE_RESPONSE", "Empty payload")
            )

        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.route,
            native_identity=native_id,
            order=None,
        )


def create_zerodha_direct_write_provider(
    feed: ZerodhaRequestDataStock | None = None,
    *,
    route: str = "ZERODHA___STK",
    spec_resolver: Callable[[str], InstrumentSpec | None] | None = None,
) -> ZerodhaDirectWriteProvider:
    """Factory bound to `RouteDescriptor.direct_write_provider_ref`."""
    return ZerodhaDirectWriteProvider(feed, route=route, spec_resolver=spec_resolver)
