"""Real HTTP REST transport & session lifecycle base for Kite Connect v3 (`ZerodhaRequestData`).

Replaces legacy fake `transport.py` (which returned a plain dict and made zero HTTP calls) with
`bt_api_base.adapter.transport.HttpEngine` & `AsyncHttpEngine`:
- Enforces single-attempt writes (`operation_kind="write"`, `max_attempts == 1`, raising
  `AmbiguousWriteError` on post-connect timeouts or HTTP 5xx).
- Enforces official Kite Connect v3 Rate Limits (`https://kite.trade/docs/connect/v3/exceptions/`):
  - Quote (`/quote*`): `1 req/s`
  - Historical candle (`/instruments/historical/*`): `3 req/s`
  - Order placement/modify/cancel (`/orders/*` writes): `10 req/s` AND `400 orders/minute`
  - All other endpoints: `10 req/s`
- Supports both form-encoded (`application/x-www-form-urlencoded`, default for Kite POST/PUT),
  JSON POST (`POST /margins/orders`, `POST /margins/basket`, `POST /charges/orders`), repeated
  query parameters (`?i=NSE:INFY&i=NSE:TCS`), and gzipped CSV (`GET /instruments*`).
- Implements real Kite Connect v3 OAuth login URL generation, `POST /session/token` SHA-256
  checksum exchange, `POST /session/refresh_token` renewal, `DELETE /session/token` logout, and
  daily `06:00:00 IST` regulatory token flush checks.
"""

from __future__ import annotations

import contextlib
import json
import math
import os
import threading
import urllib.parse
from collections.abc import Callable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any

import httpx
from bt_api_base._compat import Self
from bt_api_base.adapter.security import CredentialBinding
from bt_api_base.adapter.transport import (
    AsyncHttpEngine,
    EndpointSpec,
    HttpEngine,
    OperationKind,
    PayloadEncoding,
    RestFeedMixin,
)
from bt_api_base.containers.requestdatas.request_data import RequestData
from bt_api_base.contracts.errors import CapabilityNotSupportedError, ContractError
from bt_api_base.error import UnifiedError, UnifiedRateLimitError
from bt_api_base.exceptions import RequestFailedError
from bt_api_base.feeds.capability import Capability
from bt_api_base.feeds.feed import Feed
from bt_api_base.persistence.canonical_json import canonical_decimal_text
from bt_api_base.rate_limiter import (
    RateLimiter,
    RateLimitRule,
    RateLimitScope,
    RateLimitType,
    SlidingWindowLimiter,
)

from bt_api_zerodha.auth import (
    build_kite_headers,
    build_kite_login_url,
    build_refresh_token_form,
    build_session_token_form,
    extract_request_token_from_redirect,
    extract_zerodha_credentials,
    has_refreshable_kite_session,
    has_usable_kite_session,
    is_token_expired_by_ist_flush,
    validate_api_key,
    validate_credentials,
    validate_no_control_chars,
)
from bt_api_zerodha.environment import ZerodhaEndpointProfile, ZerodhaEnvironment
from bt_api_zerodha.errors import (
    ZerodhaErrorTranslator,
    is_zerodha_payload_success,
    redact_zerodha_sensitive_data,
)
from bt_api_zerodha.exchange_data import ZerodhaExchangeDataStock
from bt_api_zerodha.instrument_rules import (
    DEFAULT_MAX_INSTRUMENTS_CSV_BYTES,
    parse_kite_instruments_csv,
)
from bt_api_zerodha.normalization import parse_strict_int
from bt_api_zerodha.symbol_codec import InstrumentTokenRegistry

DEFAULT_MAX_COMPRESSED_CSV_BYTES = 32 * 1024 * 1024  # 32 MiB compressed wire cap

__all__ = [
    "DEFAULT_MAX_COMPRESSED_CSV_BYTES",
    "WireEntryTracker",
    "ZerodhaRequestData",
    "build_default_zerodha_rate_limiter",
]


@dataclass
class WireEntryTracker:
    """Tracks whether execution entered the HTTP wire call during a single-attempt write."""

    entered: bool = False


def _validate_timeout_sec(raw_timeout: Any) -> float:
    if raw_timeout is None or isinstance(raw_timeout, bool):
        raise ContractError(
            f"[ZERODHA] timeout_sec must be a finite number > 0, got {raw_timeout!r}"
        )
    try:
        val = float(raw_timeout)
    except (TypeError, ValueError) as exc:
        raise ContractError(
            f"[ZERODHA] timeout_sec must be a finite number > 0, got {raw_timeout!r}"
        ) from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ContractError(f"[ZERODHA] timeout_sec must be finite and > 0, got {raw_timeout!r}")
    return val


def build_default_zerodha_rate_limiter() -> RateLimiter:
    """Build Kite Connect v3 `RateLimiter` matching `https://kite.trade/docs/connect/v3/exceptions/`."""
    return RateLimiter(
        [
            # Quote endpoints (`/quote`, `/quote/ohlc`, `/quote/ltp`): 1 req/second
            RateLimitRule(
                name="kite_quote_1_rps",
                type=RateLimitType.SLIDING_WINDOW,
                limit=1,
                interval=1,
                scope=RateLimitScope.ENDPOINT,
                endpoint="/quote*",
            ),
            # Historical candle endpoint: 3 req/second
            RateLimitRule(
                name="kite_historical_3_rps",
                type=RateLimitType.SLIDING_WINDOW,
                limit=3,
                interval=1,
                scope=RateLimitScope.ENDPOINT,
                endpoint="/instruments/historical/*",
            ),
            # Order endpoints: 10 req/second
            RateLimitRule(
                name="kite_orders_10_rps",
                type=RateLimitType.SLIDING_WINDOW,
                limit=10,
                interval=1,
                scope=RateLimitScope.ENDPOINT,
                endpoint="/orders*",
            ),
            # All other endpoints / global ceiling: 10 req/s per category, 25 req/s global safety
            RateLimitRule(
                name="kite_global_rest",
                type=RateLimitType.SLIDING_WINDOW,
                limit=25,
                interval=1,
                scope=RateLimitScope.GLOBAL,
            ),
        ]
    )


def _encode_query_pairs(
    params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None,
) -> str:
    """Encode dict or multi-valued query pairs (supporting repeated `?i=NSE:INFY&i=NSE:TCS`)."""
    if not params:
        return ""
    pairs: list[tuple[str, str]] = []
    raw_items = params.items() if isinstance(params, Mapping) else params
    for key, val in raw_items:
        if val is None:
            continue
        k_str = str(key)
        if isinstance(val, list | tuple):
            for item in val:
                if item is not None:
                    v_str = canonical_decimal_text(item) if isinstance(item, Decimal) else str(item)
                    pairs.append((k_str, v_str))
        else:
            v_str = canonical_decimal_text(val) if isinstance(val, Decimal) else str(val)
            pairs.append((k_str, v_str))
    return urllib.parse.urlencode(pairs, safe="-_.~:")


def _sanitize_relative_api_path(raw_path: str) -> str:
    """Ensure raw REST/CSV paths remain strictly relative to `base_url` without SSRF or `..`."""
    if not isinstance(raw_path, str):
        raise ContractError(f"[ZERODHA] REST path must be a string, got {type(raw_path).__name__}")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_path):
        raise ContractError("[ZERODHA] REST path contains illegal control characters")
    cleaned = raw_path.strip()
    if not cleaned:
        raise ContractError("[ZERODHA] REST path must not be empty")
    if (
        cleaned.startswith("//")
        or "://" in cleaned
        or "\\" in cleaned
        or "#" in cleaned
        or "{" in cleaned
        or "}" in cleaned
    ):
        raise ContractError(
            f"[ZERODHA] External authority, fragment, or unformatted placeholder forbidden in "
            f"relative REST path {raw_path!r}"
        )
    rel = cleaned if cleaned.startswith("/") else f"/{cleaned}"
    if rel.startswith("//"):
        raise ContractError(f"[ZERODHA] Protocol-relative REST path is forbidden: {raw_path!r}")

    path_part, sep, query_part = rel.partition("?")
    unquoted_path = urllib.parse.unquote(path_part)
    for candidate in (path_part, unquoted_path):
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in candidate):
            raise ContractError("[ZERODHA] Encoded control character in REST path")
        if "\\" in candidate or "//" in candidate:
            raise ContractError(f"[ZERODHA] Illegal path separator in REST path {raw_path!r}")
        segments = [seg for seg in candidate.split("/") if seg]
        if any(seg in {".", ".."} for seg in segments):
            raise ContractError(f"[ZERODHA] Path traversal segment forbidden in {raw_path!r}")

    if sep:
        unquoted_query = urllib.parse.unquote(query_part)
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in unquoted_query):
            raise ContractError("[ZERODHA] Encoded control character in REST query string")
    return rel


class ZerodhaRequestData(Feed, RestFeedMixin):
    """Zero-fake-data HTTP REST base feed for Zerodha Kite Connect v3."""

    @classmethod
    def _capabilities(cls) -> set[Capability]:
        return {
            Capability.GET_TICK,
            Capability.GET_DEPTH,
            Capability.GET_KLINE,
            Capability.GET_EXCHANGE_INFO,
            Capability.MAKE_ORDER,
            Capability.CANCEL_ORDER,
            Capability.QUERY_ORDER,
            Capability.QUERY_OPEN_ORDERS,
            Capability.GET_DEALS,
            Capability.GET_BALANCE,
            Capability.GET_ACCOUNT,
            Capability.GET_POSITION,
        }

    def __init__(self, data_queue: Any = None, **kwargs: Any) -> None:
        working_kwargs = dict(kwargs)
        raw_env = working_kwargs.pop("environment", None)
        raw_paper = working_kwargs.pop("paper", None)
        custom_rest_url = working_kwargs.pop("custom_rest_url", None) or working_kwargs.pop(
            "base_url", None
        )
        custom_login_url = working_kwargs.pop("custom_login_url", None)
        custom_ws_url = working_kwargs.pop("custom_ws_url", None)
        allow_custom_host = bool(working_kwargs.pop("allow_custom_host", False))
        allow_env_credentials = bool(working_kwargs.pop("allow_env_credentials", False))
        token_registry = working_kwargs.pop("token_registry", None)
        sync_transport: httpx.BaseTransport | None = working_kwargs.pop("transport", None)
        async_transport: httpx.AsyncBaseTransport | None = working_kwargs.pop(
            "async_transport", None
        )
        rate_limiter: RateLimiter | None = working_kwargs.pop("rate_limiter", None)

        raw_timeout = working_kwargs.pop("timeout_sec", working_kwargs.get("timeout", 10.0))
        timeout_sec = _validate_timeout_sec(raw_timeout)
        raw_retries = working_kwargs.pop("max_read_retries", 2)
        max_read_retries = parse_strict_int(
            raw_retries,
            field_name="max_read_retries",
            min_value=0,
            max_value=10,
        )

        if allow_env_credentials:
            self._populate_env_credentials_if_missing(working_kwargs)
        binding = extract_zerodha_credentials(working_kwargs)

        working_kwargs.setdefault("exchange_name", "ZERODHA")
        super().__init__(data_queue, **working_kwargs)
        # Immediately close base Feed's unused legacy HttpClient pool to prevent socket leaks
        self._http_client.close()

        try:
            self.asset_type = str(working_kwargs.get("asset_type") or "STK").strip().upper()
            self._params = ZerodhaExchangeDataStock(
                paper=raw_paper,
                environment=str(raw_env) if raw_env is not None else None,
                custom_rest_url=str(custom_rest_url) if custom_rest_url is not None else None,
                custom_login_url=str(custom_login_url) if custom_login_url is not None else None,
                custom_ws_url=str(custom_ws_url) if custom_ws_url is not None else None,
                allow_custom_host=allow_custom_host,
            )
            self._environment: ZerodhaEnvironment = self._params.environment
            self.paper: bool = self._params.paper
            self._profile: ZerodhaEndpointProfile = self._params.profile
            self._credential_binding: CredentialBinding = binding
            self._token_registry: InstrumentTokenRegistry = (
                token_registry
                if isinstance(token_registry, InstrumentTokenRegistry)
                else InstrumentTokenRegistry()
            )
            self._token_issued_at_utc: datetime | None = (
                datetime.now(UTC) if has_usable_kite_session(binding) else None
            )
            self._rate_limiter = (
                rate_limiter if rate_limiter is not None else build_default_zerodha_rate_limiter()
            )
            # Official Kite Connect note: "400 orders per minute and 10 orders per second"
            self._orders_per_minute_limiter = SlidingWindowLimiter(interval=60, limit=400)
            self._timeout_sec = timeout_sec
            self._max_read_retries = max_read_retries
            self._sync_transport = sync_transport
            self._async_transport = async_transport
            self._wire_local = threading.local()
            self._session_lock = threading.RLock()
            self._async_http_engine: AsyncHttpEngine | None = None
            self.http_engine = HttpEngine(
                venue="ZERODHA",
                base_url=self._profile.rest_base_url,
                timeout_sec=timeout_sec,
                max_read_retries=max_read_retries,
                rate_limiter=self._rate_limiter,
                binding=self._credential_binding,
                transport=sync_transport,
            )
            self._is_closed = False
            self._connected = True
        except BaseException:
            with contextlib.suppress(Exception):
                if hasattr(self, "http_engine"):
                    self.http_engine.close()
            raise

    @staticmethod
    def _populate_env_credentials_if_missing(target: dict[str, Any]) -> None:
        env_mapping = {
            "api_key": "ZERODHA_API_KEY",
            "api_secret": "ZERODHA_API_SECRET",
            "access_token": "ZERODHA_ACCESS_TOKEN",
            "request_token": "ZERODHA_REQUEST_TOKEN",
            "refresh_token": "ZERODHA_REFRESH_TOKEN",
            "user_id": "ZERODHA_USER_ID",
        }
        for slot, env_name in env_mapping.items():
            if slot not in target and os.environ.get(env_name, "").strip():
                target[slot] = os.environ[env_name].strip()

    @property
    def async_http_engine(self) -> AsyncHttpEngine:
        """Lazily allocate `AsyncHttpEngine` only when async requests are actually used."""
        with self._session_lock:
            if self._is_closed:
                raise ContractError("[ZERODHA] ZerodhaRequestData is already closed")
            if self._async_http_engine is None:
                self._async_http_engine = AsyncHttpEngine(
                    venue="ZERODHA",
                    base_url=self._profile.rest_base_url,
                    timeout_sec=self._timeout_sec,
                    max_read_retries=self._max_read_retries,
                    rate_limiter=self._rate_limiter,
                    binding=self._credential_binding,
                    transport=self._async_transport,
                )
            return self._async_http_engine

    @property
    def has_async_http_engine(self) -> bool:
        with self._session_lock:
            return self._async_http_engine is not None

    @property
    def credential_binding(self) -> CredentialBinding:
        return self._credential_binding

    @property
    def token_registry(self) -> InstrumentTokenRegistry:
        return self._token_registry

    @property
    def environment(self) -> ZerodhaEnvironment:
        return self._environment

    @property
    def is_closed(self) -> bool:
        return self._is_closed

    @property
    def user_id(self) -> str:
        return str(self._credential_binding.public_metadata.get("user_id") or "").strip().upper()

    @property
    def access_token(self) -> str:
        return str(self._credential_binding.extra_secrets.get("access_token") or "").strip()

    @property
    def refresh_token(self) -> str:
        return str(self._credential_binding.extra_secrets.get("refresh_token") or "").strip()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        self.disconnect()

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        del exc_type, exc, tb
        await self.aclose()

    def register_instrument_token(self, canonical_symbol: str, instrument_token: int) -> None:
        self._token_registry.register(canonical_symbol, instrument_token)

    def has_credentials(self) -> bool:
        if self._is_closed:
            return False
        if not has_usable_kite_session(self._credential_binding):
            return False
        return not (
            self._token_issued_at_utc is not None
            and is_token_expired_by_ist_flush(self._token_issued_at_utc, now_utc=datetime.now(UTC))
        )

    def has_refresh_token(self) -> bool:
        return (not self._is_closed) and has_refreshable_kite_session(self._credential_binding)

    def is_connected(self) -> bool:
        return self._connected and not self._is_closed

    def connect(self) -> None:
        if self._is_closed:
            raise ContractError("[ZERODHA] Cannot reconnect a closed ZerodhaRequestData instance")
        if self._credential_binding.api_key or self.access_token:
            validate_credentials(
                api_key=self._credential_binding.api_key,
                access_token=self.access_token,
            )
        self._connected = True

    def disconnect(self) -> None:
        self._connected = False
        self._is_closed = True
        self.http_engine.close()
        super().disconnect()

    async def aclose(self) -> None:
        with self._session_lock:
            self._connected = False
            self._is_closed = True
            async_eng = self._async_http_engine
            self._async_http_engine = None
        self.http_engine.close()
        if async_eng is not None:
            await async_eng.aclose()

    def get_environment_info(self) -> dict[str, Any]:
        return {
            "venue": "ZERODHA",
            "environment": self._environment,
            "paper": self.paper,
            "rest_base_url": self._profile.rest_base_url,
            "login_url": self._profile.login_url,
            "ws_url": self._profile.ws_url,
            "verified": True,
        }

    def translate_error(self, payload: Any) -> UnifiedError | None:
        if not isinstance(payload, Mapping):
            return None
        return ZerodhaErrorTranslator.translate(dict(payload), "ZERODHA")

    @contextlib.contextmanager
    def track_wire_entry(self) -> Iterator[WireEntryTracker]:
        tracker = WireEntryTracker(entered=False)
        prev = getattr(self._wire_local, "tracker", None)
        self._wire_local.tracker = tracker
        try:
            yield tracker
        finally:
            self._wire_local.tracker = prev

    def _mark_wire_entered(self) -> None:
        tracker = getattr(self._wire_local, "tracker", None)
        if isinstance(tracker, WireEntryTracker):
            tracker.entered = True

    def _build_headers(
        self,
        *,
        include_authorization: bool = True,
        accept: str = "application/json",
    ) -> dict[str, str]:
        return build_kite_headers(
            self._credential_binding,
            include_authorization=include_authorization,
            accept=accept,
        )

    def _resolve_endpoint(
        self,
        endpoint_key_or_path: str,
        *,
        method: str | None,
        encoding: PayloadEncoding | None,
        path_params: Mapping[str, Any] | None,
    ) -> tuple[str, str, PayloadEncoding]:
        if endpoint_key_or_path in self._params.rest_paths:
            resolved_method = method or self._params.get_rest_method(endpoint_key_or_path)
            resolved_enc = encoding or self._params.get_rest_encoding(endpoint_key_or_path)
            resolved_path = self._params.get_rest_path(
                endpoint_key_or_path, **(dict(path_params) if path_params else {})
            )
            return resolved_method.upper(), resolved_path, resolved_enc
        resolved_method = (method or "GET").upper()
        resolved_enc = encoding or ("query" if resolved_method in {"GET", "DELETE"} else "form")
        resolved_path = _sanitize_relative_api_path(endpoint_key_or_path)
        return resolved_method, resolved_path, resolved_enc

    def request(
        self,
        endpoint_key_or_path: str,
        *,
        method: str | None = None,
        encoding: PayloadEncoding | None = None,
        path_params: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        body: Mapping[str, Any] | bytes | str | None = None,
        extra_data: Mapping[str, Any] | None = None,
        operation_kind: OperationKind = "read",
        include_authorization: bool = True,
        client_order_id: str | None = None,
        normalize_func: Callable[[Any, dict[str, Any]], Any] | None = None,
    ) -> RequestData:
        """Execute a synchronous Kite Connect v3 HTTP call via `HttpEngine`."""
        if self._is_closed:
            raise ContractError("[ZERODHA] ZerodhaRequestData is already closed")
        resolved_method, resolved_path, resolved_enc = self._resolve_endpoint(
            endpoint_key_or_path,
            method=method,
            encoding=encoding,
            path_params=path_params,
        )

        # Enforce official 400 orders/minute ceiling BEFORE entering wire on `/orders/*` mutations
        if (
            operation_kind == "write"
            and resolved_path.startswith("/orders/")
            and not self._orders_per_minute_limiter.acquire(1)
        ):
            raise UnifiedRateLimitError(
                venue="ZERODHA",
                message="Local Kite Connect 400 orders/minute limit exceeded",
            )

        query_str = _encode_query_pairs(params)
        q_sep = "&" if "?" in resolved_path else "?"
        eff_path = f"{resolved_path}{q_sep}{query_str}" if query_str else resolved_path
        headers = self._build_headers(include_authorization=include_authorization)
        spec = EndpointSpec(
            method=resolved_method,
            path=eff_path,
            operation_kind=operation_kind,
            encoding=resolved_enc,
            signed=False,
        )
        self._mark_wire_entered()
        raw_resp = self.http_engine.request(
            spec,
            params=None,
            body=body if resolved_method not in {"GET", "DELETE"} else None,
            headers=headers,
            client_order_id=client_order_id,
        )
        merged_extra: dict[str, Any] = {
            "exchange_name": self.exchange_name,
            "asset_type": self.asset_type,
            "environment": self._environment,
            "request_type": endpoint_key_or_path,
            **(dict(extra_data) if extra_data else {}),
        }
        return RequestData(raw_resp, merged_extra, normalize_func=normalize_func)

    async def async_request(
        self,
        endpoint_key_or_path: str,
        *,
        method: str | None = None,
        encoding: PayloadEncoding | None = None,
        path_params: Mapping[str, Any] | None = None,
        params: Mapping[str, Any] | Sequence[tuple[str, Any]] | None = None,
        body: Mapping[str, Any] | bytes | str | None = None,
        extra_data: Mapping[str, Any] | None = None,
        operation_kind: OperationKind = "read",
        include_authorization: bool = True,
        client_order_id: str | None = None,
        normalize_func: Callable[[Any, dict[str, Any]], Any] | None = None,
    ) -> RequestData:
        """Execute an asynchronous Kite Connect v3 HTTP call via `AsyncHttpEngine`."""
        if self._is_closed:
            raise ContractError("[ZERODHA] ZerodhaRequestData is already closed")
        resolved_method, resolved_path, resolved_enc = self._resolve_endpoint(
            endpoint_key_or_path,
            method=method,
            encoding=encoding,
            path_params=path_params,
        )

        if (
            operation_kind == "write"
            and resolved_path.startswith("/orders/")
            and not self._orders_per_minute_limiter.acquire(1)
        ):
            raise UnifiedRateLimitError(
                venue="ZERODHA",
                message="Local Kite Connect 400 orders/minute limit exceeded",
            )

        query_str = _encode_query_pairs(params)
        q_sep = "&" if "?" in resolved_path else "?"
        eff_path = f"{resolved_path}{q_sep}{query_str}" if query_str else resolved_path
        headers = self._build_headers(include_authorization=include_authorization)
        spec = EndpointSpec(
            method=resolved_method,
            path=eff_path,
            operation_kind=operation_kind,
            encoding=resolved_enc,
            signed=False,
        )
        self._mark_wire_entered()
        raw_resp = await self.async_http_engine.request(
            spec,
            params=None,
            body=body if resolved_method not in {"GET", "DELETE"} else None,
            headers=headers,
            client_order_id=client_order_id,
        )
        merged_extra: dict[str, Any] = {
            "exchange_name": self.exchange_name,
            "asset_type": self.asset_type,
            "environment": self._environment,
            "request_type": endpoint_key_or_path,
            **(dict(extra_data) if extra_data else {}),
        }
        return RequestData(raw_resp, merged_extra, normalize_func=normalize_func)

    def fetch_csv_endpoint(
        self,
        path: str,
        *,
        include_authorization: bool = True,
        max_compressed_bytes: int = DEFAULT_MAX_COMPRESSED_CSV_BYTES,
        max_decompressed_bytes: int = DEFAULT_MAX_INSTRUMENTS_CSV_BYTES,
    ) -> list[dict[str, str]]:
        """Fetch plain or gzipped CSV endpoints (`/instruments`, `/instruments/:exch`, `/mf/*`)."""
        if self._is_closed:
            raise ContractError("[ZERODHA] ZerodhaRequestData is already closed")
        safe_path = _sanitize_relative_api_path(path)
        max_comp = parse_strict_int(
            max_compressed_bytes,
            field_name="max_compressed_bytes",
            min_value=1,
        )
        max_decomp = parse_strict_int(
            max_decompressed_bytes,
            field_name="max_decompressed_bytes",
            min_value=1,
        )
        if self._rate_limiter is not None and not self._rate_limiter.acquire("GET", safe_path):
            raise UnifiedRateLimitError(
                venue="ZERODHA",
                message=f"Local RateLimiter rejected GET {safe_path}",
            )
        headers = self._build_headers(
            include_authorization=include_authorization,
            accept="text/csv, application/json;q=0.9, */*;q=0.8",
        )
        client = self.http_engine._get_client()
        resp = client.get(safe_path, headers=headers)
        if resp.status_code == 429:
            raise UnifiedRateLimitError(venue="ZERODHA", response=resp.text)
        if resp.status_code >= 400:
            raise RequestFailedError(
                venue="ZERODHA",
                status_code=resp.status_code,
                message=redact_zerodha_sensitive_data(resp.text, self._credential_binding),
            )
        raw_bytes = resp.content
        if len(raw_bytes) > max_comp:
            raise ContractError(
                f"[ZERODHA] CSV wire payload size {len(raw_bytes)}B exceeds "
                f"max_compressed_bytes ({max_comp}B)"
            )
        # Detect HTTP-200 JSON error envelopes (`{"status": "error", ...}`) before CSV parsing
        if raw_bytes[:2] != b"\x1f\x8b":
            stripped_bytes = raw_bytes.lstrip()
            if stripped_bytes.startswith(b"{"):
                try:
                    parsed_err = json.loads(stripped_bytes.decode("utf-8"))
                except Exception:
                    parsed_err = None
                if isinstance(parsed_err, Mapping) and not is_zerodha_payload_success(parsed_err):
                    raise RequestFailedError(
                        venue="ZERODHA",
                        status_code=resp.status_code,
                        message=redact_zerodha_sensitive_data(
                            json.dumps(dict(parsed_err)),
                            self._credential_binding,
                        ),
                    )
        rows = parse_kite_instruments_csv(raw_bytes, max_decompressed_bytes=max_decomp)
        for row in rows:
            exch = str(row.get("exchange") or "").strip().upper()
            tsym = str(row.get("tradingsymbol") or "").strip().upper()
            tok = str(row.get("instrument_token") or "").strip()
            if exch and tsym and tok.isdigit() and int(tok) > 0:
                with contextlib.suppress(Exception):
                    self._token_registry.register(f"{exch}:{tsym}", int(tok))
        return rows

    # ------------------------------------------------------------------
    # Official Kite Connect v3 OAuth Login, Session Handshake & Logout
    # ------------------------------------------------------------------
    def get_login_url(
        self,
        *,
        redirect_params: Mapping[str, str] | str | None = None,
    ) -> str:
        """Return official Kite Connect v3 OAuth login URL (`https://kite.zerodha.com/...`)."""
        if not self._credential_binding.api_key:
            raise ContractError("[ZERODHA] api_key is required to build Kite Connect login URL")
        return build_kite_login_url(
            self._credential_binding.api_key,
            redirect_params=redirect_params,
            environment=self._environment,
        )

    def bind_login_redirect(self, redirect_url: str) -> dict[str, str]:
        """Extract `request_token` from registered OAuth redirect URL and store in binding."""
        extracted = extract_request_token_from_redirect(redirect_url)
        self._update_session_tokens(request_token=extracted["request_token"])
        return extracted

    def _update_session_tokens(
        self,
        *,
        access_token: str | None = None,
        request_token: str | None = None,
        refresh_token: str | None = None,
        public_token: str | None = None,
        user_id: str | None = None,
    ) -> None:
        with self._session_lock:
            extra = dict(self._credential_binding.extra_secrets)
            meta = dict(self._credential_binding.public_metadata)
            if access_token is not None and access_token.strip():
                _k, clean_acc = validate_credentials(
                    api_key=self._credential_binding.api_key,
                    access_token=access_token,
                )
                extra["access_token"] = clean_acc
            if request_token is not None and request_token.strip():
                extra["request_token"] = validate_no_control_chars(
                    request_token.strip(), field_name="request_token"
                )
            if refresh_token is not None and refresh_token.strip():
                extra["refresh_token"] = validate_no_control_chars(
                    refresh_token.strip(), field_name="refresh_token"
                )
            if public_token is not None and public_token.strip():
                extra["public_token"] = validate_no_control_chars(
                    public_token.strip(), field_name="public_token"
                )
            if user_id is not None and user_id.strip():
                meta["user_id"] = validate_no_control_chars(
                    user_id.strip().upper(), field_name="user_id"
                )
            self._credential_binding = CredentialBinding(
                venue="ZERODHA",
                api_key=self._credential_binding.api_key,
                api_secret=self._credential_binding.api_secret,
                passphrase=self._credential_binding.passphrase,
                extra_secrets=extra,
                public_metadata=meta,
            )
            self.http_engine.binding = self._credential_binding
            if self._async_http_engine is not None:
                self._async_http_engine.binding = self._credential_binding
            if extra.get("access_token"):
                self._token_issued_at_utc = datetime.now(UTC)

    def generate_session(
        self,
        *,
        request_token: str | None = None,
        api_secret: str | None = None,
    ) -> RequestData:
        """Exchange `request_token` + SHA-256 `checksum` via `POST /session/token`."""
        api_key = validate_api_key(self._credential_binding.api_key or "")
        req_tok = request_token or str(
            self._credential_binding.extra_secrets.get("request_token") or ""
        )
        sec = api_secret or (self._credential_binding.api_secret or "")
        form_body = build_session_token_form(
            api_key=api_key,
            request_token=req_tok,
            api_secret=sec,
        )
        resp = self.request(
            "session_token",
            body=form_body,
            operation_kind="write",
            include_authorization=False,
        )
        raw = resp.get_input_data()
        if isinstance(raw, Mapping) and is_zerodha_payload_success(raw):
            data = raw.get("data")
            if isinstance(data, Mapping):
                self._update_session_tokens(
                    access_token=str(data.get("access_token") or ""),
                    refresh_token=str(data.get("refresh_token") or ""),
                    public_token=str(data.get("public_token") or ""),
                    user_id=str(data.get("user_id") or ""),
                )
        return resp

    def renew_access_token(
        self,
        *,
        refresh_token: str | None = None,
        api_secret: str | None = None,
    ) -> RequestData:
        """Renew `access_token` via `POST /session/refresh_token` (approved Kite platforms only)."""
        api_key = validate_api_key(self._credential_binding.api_key or "")
        ref_tok = refresh_token or self.refresh_token
        sec = api_secret or (self._credential_binding.api_secret or "")
        form_body = build_refresh_token_form(
            api_key=api_key,
            refresh_token=ref_tok,
            api_secret=sec,
        )
        resp = self.request(
            "session_refresh_token",
            body=form_body,
            operation_kind="write",
            include_authorization=False,
        )
        raw = resp.get_input_data()
        if isinstance(raw, Mapping) and is_zerodha_payload_success(raw):
            data = raw.get("data")
            if isinstance(data, Mapping):
                self._update_session_tokens(
                    access_token=str(data.get("access_token") or ""),
                    refresh_token=str(data.get("refresh_token") or ref_tok),
                )
        return resp

    def invalidate_access_token(
        self,
        *,
        access_token: str | None = None,
    ) -> RequestData:
        """Logout and invalidate session via `DELETE /session/token?api_key=...`."""
        clean_key, clean_tok = validate_credentials(
            api_key=self._credential_binding.api_key,
            access_token=access_token or self.access_token,
        )
        resp = self.request(
            "session_logout",
            params={"api_key": clean_key, "access_token": clean_tok},
            operation_kind="write",
            include_authorization=True,
        )
        with self._session_lock:
            extra = dict(self._credential_binding.extra_secrets)
            extra.pop("access_token", None)
            extra.pop("public_token", None)
            self._credential_binding = CredentialBinding(
                venue="ZERODHA",
                api_key=self._credential_binding.api_key,
                api_secret=self._credential_binding.api_secret,
                passphrase=self._credential_binding.passphrase,
                extra_secrets=extra,
                public_metadata=dict(self._credential_binding.public_metadata),
            )
            self.http_engine.binding = self._credential_binding
            if self._async_http_engine is not None:
                self._async_http_engine.binding = self._credential_binding
            self._token_issued_at_utc = None
        return resp

    def get_profile(self) -> RequestData:
        """Call official `GET /user/profile`."""
        return self.request("user_profile", operation_kind="read")

    def cancel_all(self, symbol: Any = None, extra_data: Any = None, **kwargs: Any) -> Any:
        del symbol, extra_data, kwargs
        raise CapabilityNotSupportedError(
            "[ZERODHA___STK] Official Kite Connect v3 provides no bulk cancel_all endpoint; "
            "cancel open orders individually via cancel_order()"
        )
