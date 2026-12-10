"""Zerodha Kite Connect v3 route driver implementing `RouteDriverPort` & `DirectWriteProviderPort`.

Strict environment & execution-backend separation (eliminating legacy fake/live conflation):
1. `environment='live'` (`execution_backend='venue_live'`):
   - Targets official Zerodha Kite Connect v3 Production (`https://api.kite.trade` &
     `wss://ws.kite.trade`).
   - Requires explicit `options['allow_production_write'] = 'true'` when `write_enabled=True`
     over a non-mock network transport (plus SEBI-mandated static IP whitelisting on the Kite
     developer portal for live order placement).
   - Strictly refuses `execution_backend='local_paper'` or `'venue_mock'`.
2. `environment='paper'` (`execution_backend='local_paper'` default, or `'venue_mock'`):
   - Official Zerodha Kite Connect provides NO public broker-hosted API sandbox/paper server
     (`sandbox`/`testnet`/`uat` fail closed in `parse_zerodha_environment`).
   - `'local_paper'` uses the isolated deterministic INR ledger (`_paper_mixin.py`, marked
     `simulated=True`, resting `LIMIT` orders stay `OPEN` until crossed).
   - `'venue_mock'` (selected automatically when a mock-transport `ZerodhaRequestDataStock` feed
     is injected in `paper` mode) exercises the 100% real Kite Connect v3 HTTP wire, containers,
     and single-attempt writer path against `https://mock.kite.local` while strictly forbidding
     any live Zerodha hosts.
"""

from __future__ import annotations

import contextlib
import queue
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal, Self, TypeVar

import httpx
from bt_api_base.contracts.errors import (
    CapabilityNotSupportedError,
    ContractError,
    SnapshotUnavailableError,
    WriteAdmissionDeniedError,
)
from bt_api_base.contracts.models import (
    AccountSummary,
    AmendOrderRequest,
    BalanceSnapshot,
    BarSnapshot,
    CancelOrderRequest,
    FillSnapshot,
    InstrumentSpec,
    OrderBookSnapshot,
    OrderLifecycleStatus,
    OrderRequest,
    OrderSide,
    OrderSnapshot,
    PositionSnapshot,
    TickerSnapshot,
    TimeInForce,
)
from bt_api_base.contracts.plugins import RouteDescriptor, VenuePluginManifest
from bt_api_base.contracts.write_safety import (
    NativeOrderIdentity,
    WriteAdmissionGrant,
    WriteOutcome,
)
from bt_api_base.exceptions import RequestFailedError

from bt_api_zerodha._paper_mixin import (
    ACTIVE_PAPER_STATUSES,
    DEFAULT_PAPER_REF_PRICES_INR,
    ZerodhaPaperExecutionMixin,
)
from bt_api_zerodha.containers import (
    ZerodhaOrderBookData,
    ZerodhaTickerData,
    extract_kite_margins_metrics,
    project_zerodha_bar_snapshots,
)
from bt_api_zerodha.direct_write_provider import (
    ZerodhaDirectWriteProvider,
    project_zerodha_order_snapshot,
)
from bt_api_zerodha.environment import ZerodhaEnvironment, parse_zerodha_environment
from bt_api_zerodha.errors import (
    classify_zerodha_error,
    extract_zerodha_error_from_exception,
    is_zerodha_payload_success,
    redact_zerodha_sensitive_data,
)
from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
from bt_api_zerodha.instrument_rules import project_zerodha_instrument_rules
from bt_api_zerodha.normalization import (
    _fill_id_order_key,
    derive_zerodha_order_tag,
    is_fill_after_cursor,
    parse_zerodha_fills_cursor,
    parse_zerodha_timestamp_utc,
    resolve_kite_candle_interval,
    to_decimal,
)
from bt_api_zerodha.symbol_codec import (
    ZerodhaSymbolCodec,
    build_default_zerodha_specs,
    parse_zerodha_symbol,
)

__all__ = [
    "ZerodhaLiveRouteDriver",
    "create_zerodha_live_route_driver",
]

_T = TypeVar("_T")
_MAX_SNAPSHOT_CACHE = 512


class ZerodhaLiveRouteDriver(ZerodhaPaperExecutionMixin):
    """`ZERODHA___STK` route driver implementing `RouteDriverPort` & `DirectWriteProviderPort`."""

    def __init__(
        self,
        *,
        manifest: VenuePluginManifest,
        descriptor: RouteDescriptor,
        route_config: Any = None,
        allow_keyring: bool = False,
        event_sink: Callable[..., Any] | None = None,
        feed: ZerodhaRequestDataStock | None = None,
    ) -> None:
        self.manifest = manifest
        self.descriptor = descriptor
        self.execution_ids_trading_day_scoped: bool = descriptor.execution_ids_trading_day_scoped
        self._market_type = descriptor.market_type.strip().upper()
        if self._market_type != "STK":
            raise ContractError(f"[ZERODHA] Unsupported route market_type: {self._market_type!r}")

        self._account_id = str(getattr(route_config, "account_id", "zerodha-default"))
        self._write_enabled = bool(getattr(route_config, "write_enabled", False))
        raw_options = getattr(route_config, "options", None) or {}
        self._options: dict[str, str] = {str(k): str(v) for k, v in dict(raw_options).items()}
        self._event_sink = event_sink
        self._lock = threading.RLock()
        self._closed = False

        rc_env = getattr(route_config, "environment", None)
        opt_env = self._options.get("environment")
        if feed is not None and rc_env is None and opt_env is None:
            self._environment: ZerodhaEnvironment = feed.environment
        else:
            env_str = (
                opt_env
                if (opt_env is not None and opt_env.strip())
                else (str(rc_env) if rc_env is not None else "paper")
            )
            self._environment = parse_zerodha_environment(env_str)

        if feed is not None and feed.environment != self._environment:
            raise ContractError(
                f"[ZERODHA] Injected feed environment {feed.environment!r} conflicts with "
                f"driver environment {self._environment!r}"
            )

        req_backend = self._options.get("execution_backend", "auto").strip().lower() or "auto"
        if req_backend not in {"auto", "venue_live", "venue_mock", "local_paper"}:
            raise ContractError(
                f"[ZERODHA] Unsupported execution_backend {req_backend!r}; "
                "expected 'auto', 'venue_live', 'venue_mock', or 'local_paper'"
            )

        if req_backend == "venue_live":
            if self._environment != "live":
                raise ContractError(
                    f"[ZERODHA] execution_backend='venue_live' requires environment='live', "
                    f"got {self._environment!r}"
                )
            self._active_backend = "venue_live"
        elif req_backend == "venue_mock":
            if self._environment == "live":
                raise ContractError(
                    "[ZERODHA] execution_backend='venue_mock' is forbidden when environment='live'"
                )
            self._active_backend = "venue_mock"
        elif req_backend == "local_paper":
            if self._environment == "live":
                raise ContractError(
                    "[ZERODHA] execution_backend='local_paper' is forbidden on environment='live'"
                )
            self._active_backend = "local_paper"
        else:
            if self._environment == "live":
                self._active_backend = "venue_live"
            elif feed is not None:
                self._active_backend = "venue_mock"
            else:
                self._active_backend = "local_paper"

        if feed is not None:
            self._feed = feed
        else:
            is_remote = self._active_backend in {"venue_live", "venue_mock"}
            creds = (
                self._resolve_route_credentials(route_config, allow_keyring=allow_keyring)
                if is_remote
                else {}
            )
            feed_kwargs: dict[str, Any] = {
                "exchange_name": descriptor.route_key,
                "asset_type": "STK",
                "environment": self._environment,
                "allow_env_credentials": (self._active_backend == "venue_live"),
                "custom_rest_url": getattr(route_config, "custom_rest_url", None),
                "custom_ws_url": getattr(route_config, "custom_ws_url", None),
            }
            feed_kwargs.update(creds)
            q: queue.Queue[Any] = queue.Queue(maxsize=1024)
            self._feed = ZerodhaRequestDataStock(q, **feed_kwargs)

        self._codec = ZerodhaSymbolCodec("STK", token_registry=self._feed.token_registry)

        allow_prod_write = self._options.get("allow_production_write", "").strip().lower() in {
            "1",
            "true",
            "yes",
        }
        uses_mock = isinstance(getattr(self._feed, "_sync_transport", None), httpx.MockTransport)
        if (
            self._write_enabled
            and self._active_backend == "venue_live"
            and not uses_mock
            and not allow_prod_write
        ):
            self._feed.disconnect()
            raise ContractError(
                "[ZERODHA] Live production writes require options['allow_production_write']='true'"
            )

        self._kite_plan = self._options.get("kite_plan", "connect").strip().lower() or "connect"
        self._specs: dict[str, InstrumentSpec] = build_default_zerodha_specs("STK")
        self._specs_fetched_at: dict[str, float] = {}
        self._specs_ttl_sec: float = max(
            0.0, float(to_decimal(self._options.get("specs_cache_ttl_sec", "300"), "300"))
        )
        self._direct_writer = ZerodhaDirectWriteProvider(
            self._feed,
            route=descriptor.route_key,
            spec_resolver=self._lookup_cached_spec,
        )
        self._tickers: OrderedDict[str, TickerSnapshot] = OrderedDict()
        self._books: OrderedDict[str, OrderBookSnapshot] = OrderedDict()
        self._bars: dict[tuple[str, str], tuple[BarSnapshot, ...]] = {}
        self._subscribed: set[str] = set()

        # Isolated local paper state
        self._initial_inr: Decimal = to_decimal(
            self._options.get("initial_equity_inr", "1000000"), "1000000"
        )
        self._paper_balances: dict[str, dict[str, Decimal]] = {}
        self._ensure_paper_account_locked(self._account_id)
        self._paper_locked_by_oid: dict[str, tuple[str, Decimal]] = {}
        self._paper_short_collateral: dict[tuple[str, str, str], Decimal] = {}
        self._paper_orders: OrderedDict[str, OrderSnapshot] = OrderedDict()
        self._paper_order_id_by_coid: dict[tuple[str, str], str] = {}
        self._paper_fills: list[FillSnapshot] = []
        self._paper_positions: dict[tuple[str, str, str], PositionSnapshot] = {}
        self._paper_seq: int = 0

    @property
    def active_backend(self) -> str:
        return self._active_backend

    @property
    def is_remote_backend(self) -> bool:
        return self._active_backend in {"venue_live", "venue_mock"}

    @property
    def environment(self) -> ZerodhaEnvironment:
        return self._environment

    @staticmethod
    def _resolve_route_credentials(
        route_config: Any,
        *,
        allow_keyring: bool,
    ) -> dict[str, str]:
        resolved: dict[str, str] = {}
        resolver = getattr(route_config, "resolve_credentials", None)
        if callable(resolver) and getattr(route_config, "credentials", None):
            for k, v in dict(resolver(allow_keyring=allow_keyring)).items():
                if v and str(v).strip():
                    resolved[str(k)] = str(v).strip()
        return resolved

    def _ensure_open(self) -> None:
        with self._lock:
            if self._closed:
                raise ContractError(
                    f"[{self.descriptor.route_key}] ZerodhaLiveRouteDriver is already closed"
                )

    def _require_remote_credentials(self, method_name: str) -> None:
        if not self._feed.has_credentials():
            raise WriteAdmissionDeniedError(
                f"[{self.descriptor.route_key}] Missing or expired Kite Connect credentials "
                f"(token api_key:access_token; daily 06:00 IST flush) for {method_name}"
            )

    def _require_paid_market_data_plan(self, capability_name: str) -> None:
        if self._kite_plan in {"personal", "free"}:
            raise CapabilityNotSupportedError(
                f"[{self.descriptor.route_key}] {capability_name} is unavailable on Kite Connect "
                "Personal (Free) plan; paid Kite Connect subscription (INR 500/month) is required"
            )

    def _call_remote_read(self, reason: str, fn: Callable[[], _T]) -> _T:
        try:
            return fn()
        except (WriteAdmissionDeniedError, CapabilityNotSupportedError, SnapshotUnavailableError):
            raise
        except RequestFailedError as req_exc:
            extracted = extract_zerodha_error_from_exception(
                req_exc, binding=self._feed.credential_binding
            )
            if extracted is not None:
                if extracted.is_auth_error:
                    raise WriteAdmissionDeniedError(
                        f"[{self.descriptor.route_key}] Kite Connect auth error "
                        f"({extracted.error_type}): {extracted.message}"
                    ) from None
                if extracted.is_permission_error:
                    raise CapabilityNotSupportedError(
                        f"[{self.descriptor.route_key}] Kite Connect permission denied "
                        f"({extracted.error_type}): {extracted.message}"
                    ) from None
                raise SnapshotUnavailableError(
                    self.descriptor.route_key,
                    f"{reason}:{extracted.error_type}:{extracted.message}",
                ) from None
            safe = redact_zerodha_sensitive_data(str(req_exc), self._feed.credential_binding)
            raise SnapshotUnavailableError(self.descriptor.route_key, f"{reason}: {safe}") from None
        except Exception as exc:
            safe = redact_zerodha_sensitive_data(str(exc), self._feed.credential_binding)
            raise SnapshotUnavailableError(self.descriptor.route_key, f"{reason}: {safe}") from None

    def _unwrap_remote_payload(self, resp: Any, *, reason: str) -> Mapping[str, Any]:
        payload = resp.get_input_data() if hasattr(resp, "get_input_data") else resp
        if not isinstance(payload, Mapping):
            raise SnapshotUnavailableError(self.descriptor.route_key, f"{reason}:non_mapping")
        if not is_zerodha_payload_success(payload):
            classified = classify_zerodha_error(payload, binding=self._feed.credential_binding)
            if classified is not None and classified.is_auth_error:
                raise WriteAdmissionDeniedError(
                    f"[{self.descriptor.route_key}] Kite Connect auth error "
                    f"({classified.error_type}): {classified.message}"
                )
            if classified is not None and classified.is_permission_error:
                raise CapabilityNotSupportedError(
                    f"[{self.descriptor.route_key}] Kite Connect permission denied "
                    f"({classified.error_type}): {classified.message}"
                )
            code = classified.error_type if classified else "KITE_ERROR"
            msg = classified.message if classified else reason
            raise SnapshotUnavailableError(self.descriptor.route_key, f"{reason}:{code}:{msg}")
        return payload

    @staticmethod
    def _cache_put_locked(
        cache: OrderedDict[str, _T],
        key: str,
        value: _T,
    ) -> None:
        cache[key] = value
        cache.move_to_end(key)
        while len(cache) > _MAX_SNAPSHOT_CACHE:
            cache.popitem(last=False)

    def canonical_symbol(self, symbol: str) -> str:
        return self._codec.to_canonical_symbol(symbol)

    def native_symbol(self, symbol: str) -> str:
        return self._codec.to_native_symbol(symbol)

    def subscribe_symbols_batch(self, symbols: Sequence[str]) -> tuple[str, ...]:
        self._require_paid_market_data_plan("market_stream")
        added: list[str] = []
        with self._lock:
            for sym in symbols:
                if sym and str(sym).strip():
                    canon = self.canonical_symbol(str(sym))
                    if canon not in self._subscribed:
                        self._subscribed.add(canon)
                        added.append(canon)
        return tuple(added)

    def _emit_event(
        self,
        *,
        strategy_scope: str | None,
        payload: object,
        allow_coalesce: bool = False,
    ) -> None:
        if self._event_sink is None:
            return
        try:
            self._event_sink(
                route=self.descriptor.route_key,
                account_id=self._account_id,
                strategy_scope=strategy_scope,
                session_generation=self.current_session_generation(),
                payload=payload,
                allow_coalesce=allow_coalesce,
            )
        except TypeError:
            self._event_sink(
                route=self.descriptor.route_key,
                account_id=self._account_id,
                strategy_scope=strategy_scope,
                session_generation=self.current_session_generation(),
                payload=payload,
            )

    # ------------------------------------------------------------------
    # Offline / Local Paper Deterministic Seeding Hooks
    # ------------------------------------------------------------------
    def seed_ticker(self, ticker: TickerSnapshot) -> None:
        canon = self.canonical_symbol(ticker.symbol)
        if (
            ticker.bid_price is not None
            and ticker.ask_price is not None
            and ticker.bid_price > ticker.ask_price
        ):
            raise ContractError(
                f"[{self.descriptor.route_key}] Inverted BBO on {canon}: "
                f"{ticker.bid_price} > {ticker.ask_price}"
            )
        normalized = TickerSnapshot(
            route=self.descriptor.route_key,
            symbol=canon,
            last_price=ticker.last_price,
            bid_price=ticker.bid_price,
            ask_price=ticker.ask_price,
            bid_size=ticker.bid_size,
            ask_size=ticker.ask_size,
            observed_at_utc=ticker.observed_at_utc,
        )
        matched: list[tuple[str | None, object]] = []
        with self._lock:
            self._cache_put_locked(self._tickers, canon, normalized)
            if self._active_backend == "local_paper":
                matched = self._match_resting_paper_orders_locked(canon, normalized)
                self._revalue_paper_positions_locked(canon, normalized)
        self._emit_event(strategy_scope=None, payload=normalized, allow_coalesce=True)
        for scope, ev in matched:
            self._emit_event(strategy_scope=scope, payload=ev, allow_coalesce=False)

    def seed_orderbook(self, book: OrderBookSnapshot) -> None:
        canon = self.canonical_symbol(book.symbol)
        normalized = OrderBookSnapshot(
            route=self.descriptor.route_key,
            symbol=canon,
            bids=book.bids,
            asks=book.asks,
            sequence=book.sequence,
            observed_at_utc=book.observed_at_utc,
        )
        with self._lock:
            self._cache_put_locked(self._books, canon, normalized)

    def seed_bars(self, symbol: str, timeframe: str, bars: Sequence[BarSnapshot]) -> None:
        canon = self.canonical_symbol(symbol)
        resolve_kite_candle_interval(timeframe)
        with self._lock:
            self._bars[(canon, timeframe.strip().lower())] = tuple(bars)

    def seed_balances(self, balances: Sequence[BalanceSnapshot]) -> None:
        with self._lock:
            for b in balances:
                if b.currency.upper() == "INR":
                    acct = b.account_id or self._account_id
                    self._paper_balances[acct] = {
                        "free": b.available,
                        "locked": b.locked,
                    }

    def seed_positions(self, positions: Sequence[PositionSnapshot]) -> None:
        with self._lock:
            self._paper_positions.clear()
            for p in positions:
                acct = p.account_id or self._account_id
                canon = self.canonical_symbol(p.symbol)
                prod = self._normalize_paper_product(p.venue_extensions.get("product"))
                ext = {**dict(p.venue_extensions), "product": prod}
                self._paper_positions[(acct, canon, prod)] = PositionSnapshot(
                    route=self.descriptor.route_key,
                    account_id=acct,
                    symbol=canon,
                    position_side=p.position_side,
                    quantity=p.quantity,
                    quantity_unit=p.quantity_unit,
                    avg_entry_price=p.avg_entry_price,
                    mark_price=p.mark_price,
                    unrealized_pnl=p.unrealized_pnl,
                    strategy_id=p.strategy_id,
                    observed_at_utc=p.observed_at_utc,
                    venue_extensions=ext,
                )

    def load_instruments_specs(self, payload: Any) -> int:
        """Ingest `/instruments` CSV or dict rows into `InstrumentSpec` & token caches."""
        projected = project_zerodha_instrument_rules(payload, market_type="STK")
        now_mono = time.monotonic()
        with self._lock:
            for sp in projected:
                canon = sp.instrument_id.canonical_symbol
                self._specs[canon] = sp
                self._specs_fetched_at[canon] = now_mono
                if sp.instrument_id.conid is not None and sp.instrument_id.conid > 0:
                    self._feed.register_instrument_token(canon, sp.instrument_id.conid)
        return len(projected)

    # ------------------------------------------------------------------
    # DirectWriteProviderPort (4 members)
    # ------------------------------------------------------------------
    def current_session_generation(self) -> int:
        return self._direct_writer.current_session_generation()

    def bump_session_generation(self) -> int:
        return self._direct_writer.bump_session_generation()

    def reserve_native_identity(
        self,
        *,
        account_id: str,
        client_order_id: str | None = None,
    ) -> NativeOrderIdentity:
        self._ensure_open()
        return self._direct_writer.reserve_native_identity(
            account_id=account_id, client_order_id=client_order_id
        )

    def _lookup_cached_spec(self, canon_symbol: str) -> InstrumentSpec | None:
        with self._lock:
            return self._specs.get(canon_symbol)

    def send_single_write(
        self,
        grant: WriteAdmissionGrant,
        operation: str,
        request: object,
    ) -> WriteOutcome:
        self._ensure_open()
        if not self._write_enabled:
            raise WriteAdmissionDeniedError(
                f"[{self.descriptor.route_key}] Write operations disabled (write_enabled=False)"
            )
        if grant.route != self.descriptor.route_key:
            raise WriteAdmissionDeniedError(
                f"[{self.descriptor.route_key}] WriteAdmissionGrant route mismatch: {grant.route!r}"
            )
        if self.is_remote_backend:
            return self._direct_writer.send_single_write(grant, operation, request)

        if operation in {"cancel_all", "cancel_all_orders"}:
            raise CapabilityNotSupportedError(
                "[ZERODHA___STK] Official Kite Connect v3 provides no bulk cancel_all endpoint"
            )
        if operation == "place_order":
            if not isinstance(request, OrderRequest):
                raise ContractError("[ZERODHA___STK] place_order requires OrderRequest")
            if request.time_in_force == TimeInForce.FOK:
                raise CapabilityNotSupportedError(
                    "[ZERODHA___STK] Kite Connect validity supports DAY, IOC, and TTL only (no FOK)"
                )
            native_id = grant.consume(expected_generation=self.current_session_generation())
            return self._paper_place_order(grant, native_id, request)
        if operation == "amend_order":
            if not isinstance(request, AmendOrderRequest):
                raise ContractError("[ZERODHA___STK] amend_order requires AmendOrderRequest")
            native_id = grant.consume(expected_generation=self.current_session_generation())
            return self._paper_amend_order(grant, native_id, request)
        if operation == "cancel_order":
            if not isinstance(request, CancelOrderRequest):
                raise ContractError("[ZERODHA___STK] cancel_order requires CancelOrderRequest")
            native_id = grant.consume(expected_generation=self.current_session_generation())
            return self._paper_cancel_order(grant, native_id, request)

        raise CapabilityNotSupportedError(
            f"[{self.descriptor.route_key}] Unsupported write operation {operation!r}"
        )

    # ------------------------------------------------------------------
    # RouteDriverPort (12+ mandatory read & lifecycle methods)
    # ------------------------------------------------------------------
    def get_instrument_spec(self, symbol: str, *, force_refresh: bool = False) -> InstrumentSpec:
        self._ensure_open()
        canon = self.canonical_symbol(symbol)
        exch, _tsym = parse_zerodha_symbol(canon, token_registry=self._feed.token_registry)

        if self.is_remote_backend:
            now_mono = time.monotonic()
            with self._lock:
                fetched_at = self._specs_fetched_at.get(canon)
                fresh = (
                    not force_refresh
                    and fetched_at is not None
                    and (now_mono - fetched_at) < self._specs_ttl_sec
                    and canon in self._specs
                )
            if not fresh and force_refresh:
                self._require_remote_credentials("get_instrument_spec")
                rows = self._call_remote_read(
                    "instruments_unavailable",
                    lambda: self._feed.get_instruments(exch),
                )
                self.load_instruments_specs(rows)
            elif not fresh and canon not in self._specs and self._feed.has_credentials():
                with contextlib.suppress(Exception):
                    rows = self._feed.get_instruments(exch)
                    self.load_instruments_specs(rows)

        with self._lock:
            existing = self._specs.get(canon)
            if existing is not None:
                if existing.instrument_id.conid:
                    self._feed.register_instrument_token(canon, existing.instrument_id.conid)
                return existing
            default_tick = Decimal("0.0025") if exch in {"CDS", "BCD"} else Decimal("0.05")
            fallback = InstrumentSpec(
                instrument_id=self._codec.to_instrument_id(canon),
                native_quantity_unit="shares",
                tick_size=default_tick,
                lot_size=Decimal("1"),
                min_qty=Decimal("1"),
                contract_multiplier=Decimal("1"),
            )
            self._specs[canon] = fallback
            return fallback

    def get_ticker(self, symbol: str) -> TickerSnapshot:
        self._ensure_open()
        self._require_paid_market_data_plan("get_ticker")
        canon = self.canonical_symbol(symbol)

        if self.is_remote_backend:
            self._require_remote_credentials("get_ticker")
            resp = self._call_remote_read(
                "ticker_unavailable",
                lambda: self._feed.get_quote([canon], mode="full"),
            )
            payload = self._unwrap_remote_payload(resp, reason="ticker_unavailable")
            data_map = payload.get("data")
            if not isinstance(data_map, Mapping) or canon not in data_map:
                raise SnapshotUnavailableError(self.descriptor.route_key, f"ticker_missing:{canon}")
            container = ZerodhaTickerData(payload, canon, "STK", has_been_json_encoded=True)
            decs = container.extract_decimals_inr()
            last_px = decs["last_price"]
            bid_px = decs["bid_price"]
            ask_px = decs["ask_price"]
            if last_px is None and bid_px is None and ask_px is None:
                raise SnapshotUnavailableError(self.descriptor.route_key, "ticker_empty")
            if bid_px is not None and ask_px is not None and bid_px > ask_px:
                raise SnapshotUnavailableError(self.descriptor.route_key, f"inverted_bbo:{canon}")
            snap = TickerSnapshot(
                route=self.descriptor.route_key,
                symbol=canon,
                last_price=last_px,
                bid_price=bid_px,
                ask_price=ask_px,
                bid_size=decs["bid_size"],
                ask_size=decs["ask_size"],
                observed_at_utc=datetime.now(UTC),
            )
            with self._lock:
                self._cache_put_locked(self._tickers, canon, snap)
            return snap

        with self._lock:
            seeded = self._tickers.get(canon)
        if seeded is not None:
            return seeded
        spec = self.get_instrument_spec(canon)
        ref = to_decimal(DEFAULT_PAPER_REF_PRICES_INR.get(canon, "100.00"), "100.00")
        return TickerSnapshot(
            route=self.descriptor.route_key,
            symbol=canon,
            last_price=ref,
            bid_price=max(spec.tick_size, ref - spec.tick_size),
            ask_price=ref + spec.tick_size,
            bid_size=Decimal("10"),
            ask_size=Decimal("10"),
            observed_at_utc=datetime.now(UTC),
        )

    def get_orderbook(self, symbol: str, *, depth: int = 20) -> OrderBookSnapshot:
        self._ensure_open()
        self._require_paid_market_data_plan("get_orderbook")
        if isinstance(depth, bool) or not isinstance(depth, int) or depth <= 0:
            raise ContractError(f"[ZERODHA] depth must be a positive integer, got {depth!r}")
        canon = self.canonical_symbol(symbol)
        # Official Kite Connect v3 `/quote` & WebSocket `full` mode expose 5 levels of market depth
        bounded = min(depth, 5)

        if self.is_remote_backend:
            self._require_remote_credentials("get_orderbook")
            resp = self._call_remote_read(
                "orderbook_unavailable",
                lambda: self._feed.get_quote([canon], mode="full"),
            )
            payload = self._unwrap_remote_payload(resp, reason="orderbook_unavailable")
            data_map = payload.get("data")
            if not isinstance(data_map, Mapping) or canon not in data_map:
                raise SnapshotUnavailableError(
                    self.descriptor.route_key, f"orderbook_missing:{canon}"
                )
            ob = ZerodhaOrderBookData(payload, canon, "STK", has_been_json_encoded=True)
            bids, asks = ob.extract_decimal_levels()
            bids = bids[:bounded]
            asks = asks[:bounded]
            if bids and asks and bids[0][0] >= asks[0][0]:
                raise SnapshotUnavailableError(
                    self.descriptor.route_key, f"crossed_orderbook:{canon}"
                )
            snap = OrderBookSnapshot(
                route=self.descriptor.route_key,
                symbol=canon,
                bids=bids,
                asks=asks,
                observed_at_utc=datetime.now(UTC),
            )
            with self._lock:
                self._cache_put_locked(self._books, canon, snap)
            return snap

        with self._lock:
            seeded = self._books.get(canon)
        if seeded is not None:
            return OrderBookSnapshot(
                route=seeded.route,
                symbol=seeded.symbol,
                bids=seeded.bids[:bounded],
                asks=seeded.asks[:bounded],
                sequence=seeded.sequence,
                observed_at_utc=seeded.observed_at_utc,
            )
        tk = self.get_ticker(canon)
        return OrderBookSnapshot(
            route=self.descriptor.route_key,
            symbol=canon,
            bids=((tk.bid_price, tk.bid_size or Decimal("10")),) if tk.bid_price else (),
            asks=((tk.ask_price, tk.ask_size or Decimal("10")),) if tk.ask_price else (),
            observed_at_utc=tk.observed_at_utc,
        )

    def get_bars(
        self,
        symbol: str,
        timeframe: str,
        *,
        limit: int = 100,
    ) -> tuple[BarSnapshot, ...]:
        self._ensure_open()
        self._require_paid_market_data_plan("kline_history")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
            raise ContractError(f"[ZERODHA] limit must be a positive integer, got {limit!r}")
        canon = self.canonical_symbol(symbol)
        # Fail-fast on unsupported intervals (e.g. legacy fake `'1W'` / `'week'`) across all modes
        resolve_kite_candle_interval(timeframe)

        if self.is_remote_backend:
            self._require_remote_credentials("get_bars")
            resp = self._call_remote_read(
                "bars_unavailable",
                lambda: self._feed.get_historical_candles(canon, timeframe, count=limit),
            )
            payload = self._unwrap_remote_payload(resp, reason="bars_unavailable")
            bars = project_zerodha_bar_snapshots(
                payload,
                route=self.descriptor.route_key,
                symbol=canon,
                timeframe=timeframe,
            )
            sliced = bars[-min(limit, 2000) :]
            with self._lock:
                self._bars[(canon, timeframe.strip().lower())] = sliced
            return sliced

        with self._lock:
            seeded = self._bars.get((canon, timeframe.strip().lower()))
        if seeded is not None:
            return seeded[-min(limit, 2000) :]
        return ()

    def fetch_balances(self, account_id: str) -> tuple[BalanceSnapshot, ...]:
        self._ensure_open()
        if self.is_remote_backend:
            self._require_remote_credentials("fetch_balances")
            resp = self._call_remote_read("balances_unavailable", self._feed.get_margins)
            payload = self._unwrap_remote_payload(resp, reason="balances_unavailable")
            metrics = extract_kite_margins_metrics(payload)
            avail = metrics["available_margin"]
            used = metrics["used_margin"]
            total = metrics["total_margin"]
            return (
                BalanceSnapshot(
                    route=self.descriptor.route_key,
                    account_id=account_id,
                    currency="INR",
                    total=total,
                    available=avail,
                    locked=used,
                    observed_at_utc=datetime.now(UTC),
                    venue_extensions={
                        "exchange": "ZERODHA",
                        "environment": self._environment,
                        "execution_backend": self._active_backend,
                        "available_cash": str(metrics["available_cash"]),
                        "opening_balance": str(metrics["opening_balance"]),
                        "live_balance": str(metrics["live_balance"]),
                        "intraday_payin": str(metrics["intraday_payin"]),
                        "collateral": str(metrics["collateral"]),
                        "unrealized_pnl": str(metrics["unrealized_pnl"]),
                        "realized_pnl": str(metrics["realized_pnl"]),
                    },
                ),
            )

        with self._lock:
            bal = self._ensure_paper_account_locked(account_id)
            free = bal["free"]
            locked = bal["locked"]
            total_unrl, long_mkt_val = self._paper_portfolio_valuation_locked(account_id)
        return (
            BalanceSnapshot(
                route=self.descriptor.route_key,
                account_id=account_id,
                currency="INR",
                total=free + locked,
                available=free,
                locked=locked,
                observed_at_utc=datetime.now(UTC),
                venue_extensions={
                    "exchange": "ZERODHA",
                    "environment": "paper",
                    "execution_backend": "local_paper",
                    "simulated": True,
                    "unrealized_pnl": str(total_unrl),
                    "long_market_value": str(long_mkt_val),
                },
            ),
        )

    def get_account_summary(self, account_id: str) -> AccountSummary:
        self._ensure_open()
        balances = self.fetch_balances(account_id)
        inr = balances[0]
        unrl = to_decimal(inr.venue_extensions.get("unrealized_pnl"), "0")
        if self._active_backend == "local_paper":
            with self._lock:
                short_unrl = sum(
                    (
                        (pos.unrealized_pnl or Decimal("0"))
                        for (acct, _sym, _prod), pos in self._paper_positions.items()
                        if acct == account_id and pos.position_side == "SHORT"
                    ),
                    Decimal("0"),
                )
            long_mkt_val = to_decimal(inr.venue_extensions.get("long_market_value"), "0")
            equity = inr.total + long_mkt_val + short_unrl
        else:
            equity = inr.total + unrl
        ext: dict[str, Any] = {
            "exchange": "ZERODHA",
            "environment": self._environment,
            "execution_backend": self._active_backend,
            "unrealized_pnl": str(unrl),
        }
        if self._active_backend == "local_paper":
            ext["simulated"] = True
        return AccountSummary(
            route=self.descriptor.route_key,
            account_id=account_id,
            valuation_currency="INR",
            equity=equity,
            available_margin=inr.available,
            used_margin=inr.locked,
            observed_at_utc=inr.observed_at_utc,
            venue_extensions=ext,
        )

    def fetch_positions(self, account_id: str) -> tuple[PositionSnapshot, ...]:
        self._ensure_open()
        if self.is_remote_backend:
            self._require_remote_credentials("fetch_positions")
            resp = self._call_remote_read("positions_unavailable", self._feed.get_positions)
            payload = self._unwrap_remote_payload(resp, reason="positions_unavailable")
            raw_data = payload.get("data")
            if raw_data is None:
                return ()
            if not isinstance(raw_data, Mapping) or not isinstance(raw_data.get("net"), list):
                raise SnapshotUnavailableError(self.descriptor.route_key, "positions_malformed")
            rows: list[Any] = raw_data["net"]
            now_utc = datetime.now(UTC)
            out: list[PositionSnapshot] = []
            for row in rows:
                if not isinstance(row, Mapping):
                    continue
                exch = str(row.get("exchange") or "").strip().upper()
                tsym = str(row.get("tradingsymbol") or "").strip().upper()
                if not exch or not tsym:
                    continue
                try:
                    canon = self.canonical_symbol(f"{exch}:{tsym}")
                except ContractError:
                    continue
                tok_dec = to_decimal(row.get("instrument_token"), "0")
                if tok_dec > Decimal("0") and tok_dec == tok_dec.to_integral_value():
                    self._feed.register_instrument_token(canon, int(tok_dec))

                net_qty = to_decimal(row.get("quantity"), "0")
                if net_qty == Decimal("0"):
                    continue

                side: Literal["LONG", "SHORT"]
                if net_qty > Decimal("0"):
                    side = "LONG"
                    avg_dec = to_decimal(
                        row.get("average_price")
                        if row.get("average_price") not in (None, "", 0, 0.0)
                        else row.get("buy_price"),
                        "0",
                    )
                else:
                    side = "SHORT"
                    avg_dec = abs(
                        to_decimal(
                            row.get("average_price")
                            if row.get("average_price") not in (None, "", 0, 0.0)
                            else row.get("sell_price"),
                            "0",
                        )
                    )
                ltp_dec = to_decimal(row.get("last_price"), "0")
                unrl_dec = to_decimal(
                    row.get("unrealised") if row.get("unrealised") is not None else row.get("pnl"),
                    "0",
                )
                real_dec = to_decimal(row.get("realised"), "0")
                out.append(
                    PositionSnapshot(
                        route=self.descriptor.route_key,
                        account_id=account_id,
                        symbol=canon,
                        position_side=side,
                        quantity=abs(net_qty),
                        quantity_unit="shares",
                        avg_entry_price=avg_dec if avg_dec > Decimal("0") else None,
                        mark_price=ltp_dec if ltp_dec > Decimal("0") else None,
                        unrealized_pnl=unrl_dec,
                        observed_at_utc=now_utc,
                        venue_extensions={
                            "exchange": "ZERODHA",
                            "kite_exchange": exch,
                            "tradingsymbol": tsym,
                            "product": str(row.get("product") or "MIS").upper(),
                            "overnight_quantity": str(
                                to_decimal(row.get("overnight_quantity"), "0")
                            ),
                            "multiplier": str(to_decimal(row.get("multiplier"), "1")),
                            "m2m": str(to_decimal(row.get("m2m"), "0")),
                            "realized_pnl": str(real_dec),
                        },
                    )
                )
            return tuple(out)

        with self._lock:
            return tuple(p for p in self._paper_positions.values() if p.account_id == account_id)

    def fetch_holdings(self, account_id: str) -> tuple[PositionSnapshot, ...]:
        """Fetch Demat holdings via official `GET /portfolio/holdings`."""
        self._ensure_open()
        if not self.is_remote_backend:
            return ()
        self._require_remote_credentials("fetch_holdings")
        resp = self._call_remote_read("holdings_unavailable", self._feed.get_holdings)
        payload = self._unwrap_remote_payload(resp, reason="holdings_unavailable")
        rows = payload.get("data")
        if rows is None:
            return ()
        if not isinstance(rows, list):
            raise SnapshotUnavailableError(self.descriptor.route_key, "holdings_malformed")

        now_utc = datetime.now(UTC)
        out: list[PositionSnapshot] = []
        for row in rows:
            if not isinstance(row, Mapping):
                continue
            qty = to_decimal(row.get("quantity"), "0") + to_decimal(row.get("t1_quantity"), "0")
            if qty <= Decimal("0"):
                continue
            exch = str(row.get("exchange") or "NSE").strip().upper()
            tsym = str(row.get("tradingsymbol") or "").strip().upper()
            if not tsym:
                continue
            try:
                canon = self.canonical_symbol(f"{exch}:{tsym}")
            except ContractError:
                continue
            tok_dec = to_decimal(row.get("instrument_token"), "0")
            if tok_dec > Decimal("0") and tok_dec == tok_dec.to_integral_value():
                self._feed.register_instrument_token(canon, int(tok_dec))
            avg_px = to_decimal(row.get("average_price"), "0")
            ltp_px = to_decimal(row.get("last_price"), "0")
            pnl_dec = to_decimal(row.get("pnl"), "0")
            out.append(
                PositionSnapshot(
                    route=self.descriptor.route_key,
                    account_id=account_id,
                    symbol=canon,
                    position_side="LONG",
                    quantity=qty,
                    quantity_unit="shares",
                    avg_entry_price=avg_px if avg_px > Decimal("0") else None,
                    mark_price=ltp_px if ltp_px > Decimal("0") else None,
                    unrealized_pnl=pnl_dec,
                    observed_at_utc=now_utc,
                    venue_extensions={
                        "exchange": "ZERODHA",
                        "holding_type": "DEMAT_HOLDING",
                        "kite_exchange": exch,
                        "tradingsymbol": tsym,
                        "isin": str(row.get("isin") or ""),
                        "t1_quantity": str(to_decimal(row.get("t1_quantity"), "0")),
                        "realised_quantity": str(to_decimal(row.get("realised_quantity"), "0")),
                        "authorised_quantity": str(to_decimal(row.get("authorised_quantity"), "0")),
                        "collateral_quantity": str(to_decimal(row.get("collateral_quantity"), "0")),
                    },
                )
            )
        return tuple(out)

    def fetch_open_orders(self, account_id: str) -> tuple[OrderSnapshot, ...]:
        self._ensure_open()
        if self.is_remote_backend:
            self._require_remote_credentials("fetch_open_orders")
            resp = self._call_remote_read("open_orders_unavailable", self._feed.get_orders)
            payload = self._unwrap_remote_payload(resp, reason="open_orders_unavailable")
            raw_data = payload.get("data")
            if raw_data is None:
                return ()
            if not isinstance(raw_data, list):
                raise SnapshotUnavailableError(self.descriptor.route_key, "open_orders_malformed")
            active: list[OrderSnapshot] = []
            for row in raw_data:
                if not isinstance(row, Mapping):
                    continue
                exch = str(row.get("exchange") or "NSE").strip().upper()
                tsym = str(row.get("tradingsymbol") or "INFY").strip().upper()
                oid = str(row.get("order_id") or "").strip()
                tag_str = str(row.get("tag") or "").strip() or None
                if tag_str is None and isinstance(row.get("tags"), list) and row["tags"]:
                    tag_str = str(row["tags"][0] or "").strip() or None
                coid = self._direct_writer.lookup_client_order_id(
                    oid, tag=tag_str, account_id=account_id
                )
                strat = self._direct_writer.lookup_strategy_id(oid, account_id=account_id)
                snap = project_zerodha_order_snapshot(
                    row,
                    route=self.descriptor.route_key,
                    account_id=account_id,
                    codec=self._codec,
                    symbol_fallback=f"{exch}:{tsym}",
                    fallback_order_id=oid,
                    client_order_id=coid,
                    strategy_id=strat,
                )
                if oid:
                    self._direct_writer._record_tracked_order(
                        oid_str=oid,
                        coid_str=coid or oid,
                        tag_str=tag_str or "",
                        snap=snap,
                        strategy_id=strat,
                    )
                if snap.status in {
                    OrderLifecycleStatus.SUBMITTED,
                    OrderLifecycleStatus.OPEN,
                    OrderLifecycleStatus.PARTIALLY_FILLED,
                }:
                    active.append(snap)
            return tuple(active)

        with self._lock:
            return tuple(
                o
                for o in self._paper_orders.values()
                if o.account_id == account_id and o.status in ACTIVE_PAPER_STATUSES
            )

    def fetch_fills(
        self,
        account_id: str,
        *,
        cursor: str | None = None,
    ) -> tuple[tuple[FillSnapshot, ...], str | None]:
        self._ensure_open()
        cur_ms, cur_fid = parse_zerodha_fills_cursor(cursor)

        if self.is_remote_backend:
            self._require_remote_credentials("fetch_fills")
            resp = self._call_remote_read("fills_unavailable", self._feed.get_trades)
            payload = self._unwrap_remote_payload(resp, reason="fills_unavailable")
            raw_data = payload.get("data")
            if raw_data is None:
                return (), cursor
            if not isinstance(raw_data, list):
                raise SnapshotUnavailableError(self.descriptor.route_key, "fills_malformed")
            matching: list[tuple[int, FillSnapshot]] = []
            for row in raw_data:
                if not isinstance(row, Mapping):
                    continue
                exch = str(row.get("exchange") or "").strip().upper()
                tsym = str(row.get("tradingsymbol") or "").strip().upper()
                if not exch or not tsym:
                    continue
                try:
                    canon = self.canonical_symbol(f"{exch}:{tsym}")
                except ContractError:
                    continue
                tid = str(row.get("trade_id") or "").strip()
                oid = str(row.get("order_id") or "").strip()
                if not tid or not oid:
                    continue
                px = to_decimal(row.get("average_price"), "0")
                qty = to_decimal(row.get("quantity"), "0")
                if px <= Decimal("0") or qty <= Decimal("0"):
                    continue
                ts_utc = parse_zerodha_timestamp_utc(
                    row.get("fill_timestamp")
                    or row.get("exchange_timestamp")
                    or row.get("order_timestamp")
                )
                exec_ms = int(ts_utc.timestamp() * 1000)
                if not is_fill_after_cursor(
                    exec_ms=exec_ms, fill_id=tid, cursor_ms=cur_ms, cursor_fid=cur_fid
                ):
                    continue
                side = (
                    OrderSide.SELL
                    if str(row.get("transaction_type") or "").strip().upper() == "SELL"
                    else OrderSide.BUY
                )
                coid = self._direct_writer.lookup_client_order_id(oid, account_id=account_id)
                strat = self._direct_writer.lookup_strategy_id(oid, account_id=account_id)
                snap = FillSnapshot(
                    route=self.descriptor.route_key,
                    account_id=account_id,
                    symbol=canon,
                    fill_id=tid,
                    order_id=oid,
                    client_order_id=coid,
                    side=side,
                    price=px,
                    quantity=qty,
                    quantity_unit="shares",
                    fee=Decimal("0"),
                    fee_currency="INR",
                    strategy_id=strat,
                    occurred_at_utc=ts_utc,
                    venue_extensions={
                        "exchange": "ZERODHA",
                        "kite_exchange": exch,
                        "tradingsymbol": tsym,
                        "product": str(row.get("product") or "MIS").upper(),
                        "exchange_order_id": str(row.get("exchange_order_id") or ""),
                    },
                )
                matching.append((exec_ms, snap))

            matching.sort(key=lambda it: (it[0], _fill_id_order_key(it[1].fill_id)))
            fills_out = tuple(it[1] for it in matching)
            next_cur = f"{matching[-1][0]}:{matching[-1][1].fill_id}" if matching else cursor
            return fills_out, next_cur

        with self._lock:
            paper_matching: list[tuple[int, FillSnapshot]] = []
            for f in self._paper_fills:
                if f.account_id != account_id:
                    continue
                ms = int(f.occurred_at_utc.timestamp() * 1000)
                if is_fill_after_cursor(
                    exec_ms=ms, fill_id=f.fill_id, cursor_ms=cur_ms, cursor_fid=cur_fid
                ):
                    paper_matching.append((ms, f))
        paper_matching.sort(key=lambda it: (it[0], _fill_id_order_key(it[1].fill_id)))
        out_p = tuple(it[1] for it in paper_matching)
        next_p = (
            f"{paper_matching[-1][0]}:{paper_matching[-1][1].fill_id}" if paper_matching else cursor
        )
        return out_p, next_p

    def get_order(
        self,
        account_id: str,
        symbol: str,
        *,
        order_id: str | None = None,
        client_order_id: str | None = None,
    ) -> OrderSnapshot | None:
        self._ensure_open()
        canon = self.canonical_symbol(symbol)
        oid_clean = (
            str(order_id).strip() if order_id is not None and str(order_id).strip() else None
        )
        coid_clean = (
            client_order_id.strip()
            if client_order_id is not None and client_order_id.strip()
            else None
        )
        if oid_clean is None and coid_clean is None:
            return None

        if self.is_remote_backend:
            self._require_remote_credentials("get_order")
            resolved_oid = oid_clean or (
                self._direct_writer.lookup_venue_order_id(coid_clean, account_id=account_id)
                if coid_clean
                else None
            )

            if resolved_oid is not None:
                try:
                    resp = self._feed.get_order_history(resolved_oid)
                except RequestFailedError as req_exc:
                    extracted = extract_zerodha_error_from_exception(
                        req_exc, binding=self._feed.credential_binding
                    )
                    if extracted is not None and extracted.error_type in {
                        "InputException",
                        "OrderException",
                    }:
                        resp = None
                    else:

                        def _rethrow_history_err(err: RequestFailedError = req_exc) -> Any:
                            raise err

                        resp = self._call_remote_read(
                            "order_history_unavailable",
                            _rethrow_history_err,
                        )
                if resp is not None:
                    payload = self._unwrap_remote_payload(resp, reason="order_history_unavailable")
                    from bt_api_zerodha.containers import extract_zerodha_order_row

                    matched_row = extract_zerodha_order_row(payload, target_order_id=resolved_oid)
                    if matched_row:
                        coid = coid_clean or self._direct_writer.lookup_client_order_id(
                            resolved_oid, account_id=account_id
                        )
                        strat = self._direct_writer.lookup_strategy_id(
                            resolved_oid, account_id=account_id
                        )
                        snap = project_zerodha_order_snapshot(
                            matched_row,
                            route=self.descriptor.route_key,
                            account_id=account_id,
                            codec=self._codec,
                            symbol_fallback=canon,
                            fallback_order_id=resolved_oid,
                            client_order_id=coid,
                            strategy_id=strat,
                        )
                        return snap if snap.symbol == canon else None

            # Fallback: scan `GET /orders` by `order_id`, exact `tag`, or hashed `ZK...` tag
            derived_coid_tag: str | None = None
            if coid_clean is not None:
                with contextlib.suppress(ContractError):
                    derived_coid_tag = derive_zerodha_order_tag(coid_clean) or None

            book_resp = self._call_remote_read("orders_unavailable", self._feed.get_orders)
            book_payload = self._unwrap_remote_payload(book_resp, reason="orders_unavailable")
            rows = book_payload.get("data")
            if isinstance(rows, list):
                for row in reversed(rows):
                    if not isinstance(row, Mapping):
                        continue
                    r_oid = str(row.get("order_id") or "").strip()
                    r_tag = str(row.get("tag") or "").strip()
                    if not r_tag and isinstance(row.get("tags"), list) and row["tags"]:
                        r_tag = str(row["tags"][0] or "").strip()
                    oid_match = oid_clean is not None and oid_clean == r_oid
                    tag_match = (
                        coid_clean is not None
                        and bool(r_tag)
                        and (
                            r_tag == coid_clean
                            or (derived_coid_tag is not None and r_tag == derived_coid_tag)
                        )
                    )
                    if oid_match or tag_match:
                        strat = (
                            self._direct_writer.lookup_strategy_id(r_oid, account_id=account_id)
                            if r_oid
                            else None
                        )
                        eff_coid = coid_clean or (
                            self._direct_writer.lookup_client_order_id(
                                r_oid, tag=r_tag or None, account_id=account_id
                            )
                            if r_oid
                            else (r_tag or None)
                        )
                        snap = project_zerodha_order_snapshot(
                            row,
                            route=self.descriptor.route_key,
                            account_id=account_id,
                            codec=self._codec,
                            symbol_fallback=canon,
                            fallback_order_id=r_oid,
                            client_order_id=eff_coid,
                            strategy_id=strat,
                        )
                        if snap.symbol == canon:
                            if r_oid and eff_coid:
                                self._direct_writer._record_tracked_order(
                                    oid_str=r_oid,
                                    coid_str=eff_coid,
                                    tag_str=r_tag,
                                    snap=snap,
                                    strategy_id=strat,
                                )
                            return snap
            return None

        with self._lock:
            oid = (
                oid_clean
                if oid_clean is not None
                else self._paper_order_id_by_coid.get((account_id, coid_clean or ""))
            )
            cand = self._paper_orders.get(oid or "")
            if cand is not None and cand.account_id == account_id and cand.symbol == canon:
                return cand
        return None

    def export_hot_state(self) -> dict[str, Any]:
        with self._lock:
            return {
                "route": self.descriptor.route_key,
                "account_id": self._account_id,
                "environment": self._environment,
                "execution_backend": self._active_backend,
                "kite_plan": self._kite_plan,
                "rest_base_url": self._feed.get_environment_info()["rest_base_url"],
                "write_enabled": self._write_enabled,
                "subscribed_symbols": sorted(self._subscribed),
            }

    def raw_target(self) -> object:
        return self._feed

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
        self._direct_writer.close(disconnect_feed=False)
        self._feed.disconnect()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.close()


def create_zerodha_live_route_driver(
    *,
    manifest: VenuePluginManifest,
    descriptor: RouteDescriptor,
    route_config: Any = None,
    allow_keyring: bool = False,
    event_sink: Callable[..., Any] | None = None,
) -> ZerodhaLiveRouteDriver:
    """Factory bound to `RouteDescriptor.route_driver_ref` for `ZERODHA___STK`."""
    return ZerodhaLiveRouteDriver(
        manifest=manifest,
        descriptor=descriptor,
        route_config=route_config,
        allow_keyring=allow_keyring,
        event_sink=event_sink,
    )
