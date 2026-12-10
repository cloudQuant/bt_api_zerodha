"""Concrete L0 typed ports for Zerodha Kite Connect v3 (`ZERODHA___STK`).

Implements all 6 neutral L0 provider ports from `bt_api_base.contracts.ports`:
1. `ZerodhaSymbolCodec` (`SymbolCodecPort`)
2. `ZerodhaMarketStream` (`MarketStreamPort` — Big-Endian binary ticks/depth + JSON postbacks)
3. `ZerodhaAccountSessionAdapter` (`AccountSessionPort` — verifies via `GET /user/profile`,
   supports `POST /session/refresh_token` when approved-platform `refresh_token` is available,
   and enforces `06:00 IST` daily regulatory flush)
4. `ZerodhaMarketSessionAdapter` (`MarketSessionProviderPort` — verifies Paid Connect market-data
   readiness via stream health or `GET /quote/ltp`, latching `is_market_ready() == False` when
   Personal Free plan `PermissionException` is observed)
5. `ZerodhaExecutionIdentityAssuranceAdapter` (`ExecutionIdentityAssurancePort` — verifies remote
   `user_id` & `broker == "ZERODHA"` from `GET /user/profile` and `live`/`paper` environment,
   failing closed on unavailable `sandbox`/`testnet`/`uat`)
6. `ZerodhaOrderPositionEvidenceAdapter` (`OrderPositionEvidencePort` — verifies authoritative
   `GET /orders` + `GET /portfolio/positions` cuts)
"""

from __future__ import annotations

import threading
from collections.abc import Mapping
from typing import Any

from bt_api_base.contracts.ports import (
    AccountSessionPort,
    ExecutionIdentityAssurancePort,
    MarketSessionProviderPort,
    MarketStreamPort,
    OrderPositionEvidencePort,
)
from bt_api_base.exceptions import RequestFailedError

from bt_api_zerodha.environment import parse_zerodha_environment
from bt_api_zerodha.errors import (
    classify_zerodha_error,
    extract_zerodha_error_from_exception,
    is_zerodha_payload_success,
)
from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
from bt_api_zerodha.symbol_codec import ZerodhaSymbolCodec
from bt_api_zerodha.websocket import ZerodhaMarketStream

__all__ = [
    "ZerodhaAccountSessionAdapter",
    "ZerodhaExecutionIdentityAssuranceAdapter",
    "ZerodhaMarketSessionAdapter",
    "ZerodhaMarketStream",
    "ZerodhaOrderPositionEvidenceAdapter",
    "ZerodhaSymbolCodec",
    "create_zerodha_account_session_port",
    "create_zerodha_identity_assurance_port",
    "create_zerodha_market_session_port",
    "create_zerodha_market_stream_port",
    "create_zerodha_order_position_evidence_port",
    "create_zerodha_symbol_codec",
]


def _is_valid_zerodha_profile_data(raw: Any) -> tuple[bool, str]:
    """Verify `GET /user/profile` envelope carries non-empty `user_id` and `broker == 'ZERODHA'`."""
    if not isinstance(raw, Mapping) or not is_zerodha_payload_success(raw):
        return False, ""
    data = raw.get("data")
    if not isinstance(data, Mapping):
        return False, ""
    remote_uid = str(data.get("user_id") or "").strip().upper()
    broker = str(data.get("broker") or "").strip().upper()
    if not remote_uid or broker != "ZERODHA":
        return False, ""
    return True, remote_uid


class ZerodhaAccountSessionAdapter(AccountSessionPort):
    """Account session port verified via `GET /user/profile`."""

    def __init__(self, feed: ZerodhaRequestDataStock) -> None:
        self._feed = feed
        self._lock = threading.RLock()
        self._generation = 1
        self._verified_ok = False

    def bump_generation(self) -> int:
        with self._lock:
            self._generation += 1
            self._verified_ok = False
            return self._generation

    def session_generation(self) -> int:
        with self._lock:
            return self._generation

    def refresh_and_bump(self) -> bool:
        """Renew `access_token` via `POST /session/refresh_token` (when available) and bump gen."""
        if self._feed.is_closed or not self._feed.has_refresh_token():
            with self._lock:
                self._verified_ok = False
            return False
        try:
            resp = self._feed.renew_access_token()
            raw = resp.get_input_data()
            ok = is_zerodha_payload_success(raw)
            with self._lock:
                if ok:
                    self._generation += 1
                self._verified_ok = ok
            return ok
        except Exception:
            with self._lock:
                self._verified_ok = False
            return False

    def verify_once(self) -> bool:
        if self._feed.is_closed or not self._feed.has_credentials():
            with self._lock:
                self._verified_ok = False
            return False
        try:
            resp = self._feed.get_profile()
            raw = resp.get_input_data()
            ok, _uid = _is_valid_zerodha_profile_data(raw)
            with self._lock:
                self._verified_ok = ok
            return ok
        except Exception:
            with self._lock:
                self._verified_ok = False
            return False

    def is_ready(self) -> bool:
        if self._feed.is_closed or not self._feed.has_credentials():
            return False
        with self._lock:
            return self._verified_ok


class ZerodhaMarketSessionAdapter(MarketSessionProviderPort):
    """Market data session readiness port (distinguishes Paid Connect vs Personal Free plan)."""

    def __init__(
        self,
        feed: ZerodhaRequestDataStock,
        stream: MarketStreamPort | None = None,
        *,
        probe_symbol: str = "NSE:INFY",
    ) -> None:
        self._feed = feed
        self._stream = stream
        self._probe_symbol = probe_symbol
        self._lock = threading.RLock()
        self._paid_access_denied = False
        self._denied_for_token: str | None = None

    def verify_paid_market_data_access(self) -> bool:
        """Probe `GET /quote/ltp`; latches denial ONLY on explicit PermissionException."""
        if self._feed.is_closed or not self._feed.has_credentials():
            return False
        cur_tok = self._feed.access_token
        perm_denied = False
        try:
            resp = self._feed.get_quote([self._probe_symbol], mode="ltp")
            raw = resp.get_input_data()
            ok = is_zerodha_payload_success(raw)
            if not ok and isinstance(raw, Mapping):
                classified = classify_zerodha_error(raw, binding=self._feed.credential_binding)
                perm_denied = bool(classified is not None and classified.is_permission_error)
        except RequestFailedError as req_exc:
            ok = False
            extracted = extract_zerodha_error_from_exception(
                req_exc, binding=self._feed.credential_binding
            )
            perm_denied = bool(extracted is not None and extracted.is_permission_error)
        except Exception:
            ok = False
        with self._lock:
            if ok:
                self._paid_access_denied = False
                self._denied_for_token = None
                return True
            if perm_denied:
                self._paid_access_denied = True
                self._denied_for_token = cur_tok
            return False

    def is_market_ready(self) -> bool:
        if self._feed.is_closed:
            return False
        with self._lock:
            if self._paid_access_denied:
                if self._feed.access_token == self._denied_for_token:
                    return False
                self._paid_access_denied = False
                self._denied_for_token = None
        if self._stream is not None and self._stream.is_healthy:
            return True
        return self._feed.is_connected() and self._feed.has_credentials()


class ZerodhaExecutionIdentityAssuranceAdapter(ExecutionIdentityAssurancePort):
    """Verifies environment (`live`/`paper`) and remote `user_id` via `GET /user/profile`.

    Fails closed (`False`) if `expected_environment` is `'sandbox'` / `'testnet'` / `'uat'`
    (unavailable on Zerodha Kite Connect v3) or if remote `user_id` / `broker` mismatches.
    """

    def __init__(
        self,
        feed: ZerodhaRequestDataStock,
        account_id: str = "zerodha-default",
        *,
        expected_user_id: str | None = None,
    ) -> None:
        self._feed = feed
        self._account_id = account_id
        self._expected_user_id = (
            expected_user_id.strip().upper()
            if expected_user_id and expected_user_id.strip()
            else (feed.user_id or None)
        )

    def verify_account_identity(self, expected_account_id: str, expected_environment: str) -> bool:
        if self._feed.is_closed or expected_account_id != self._account_id:
            return False
        try:
            norm_env = parse_zerodha_environment(expected_environment)
        except Exception:
            return False
        env_info = self._feed.get_environment_info()
        if not env_info.get("verified") or env_info.get("environment") != norm_env:
            return False
        if not self._feed.has_credentials():
            return False
        try:
            resp = self._feed.get_profile()
            ok, remote_uid = _is_valid_zerodha_profile_data(resp.get_input_data())
            if not ok:
                return False
            return self._expected_user_id is None or remote_uid == self._expected_user_id
        except Exception:
            return False


class ZerodhaOrderPositionEvidenceAdapter(OrderPositionEvidencePort):
    """Verifies authoritative order (`GET /orders`) and position (`/portfolio/positions`) cuts."""

    def __init__(
        self,
        feed: ZerodhaRequestDataStock,
        account_id: str = "zerodha-default",
    ) -> None:
        self._feed = feed
        self._account_id = account_id

    def has_authoritative_cut(self, account_id: str) -> bool:
        if self._feed.is_closed or account_id != self._account_id:
            return False
        if not self._feed.has_credentials():
            return False
        try:
            ord_raw = self._feed.get_orders().get_input_data()
            pos_raw = self._feed.get_positions().get_input_data()
            if not (is_zerodha_payload_success(ord_raw) and is_zerodha_payload_success(pos_raw)):
                return False
            ord_data = ord_raw.get("data") if isinstance(ord_raw, Mapping) else None
            pos_data = pos_raw.get("data") if isinstance(pos_raw, Mapping) else None
            return isinstance(ord_data, list) and (
                isinstance(pos_data, Mapping) and isinstance(pos_data.get("net"), list)
            )
        except Exception:
            return False


def create_zerodha_symbol_codec() -> ZerodhaSymbolCodec:
    return ZerodhaSymbolCodec("STK")


def create_zerodha_market_stream_port(
    route: str = "ZERODHA___STK", **kwargs: Any
) -> ZerodhaMarketStream:
    return ZerodhaMarketStream(route=route, **kwargs)


def create_zerodha_account_session_port(
    feed: ZerodhaRequestDataStock,
) -> ZerodhaAccountSessionAdapter:
    return ZerodhaAccountSessionAdapter(feed)


def create_zerodha_market_session_port(
    feed: ZerodhaRequestDataStock,
    stream: MarketStreamPort | None = None,
) -> ZerodhaMarketSessionAdapter:
    return ZerodhaMarketSessionAdapter(feed, stream=stream)


def create_zerodha_identity_assurance_port(
    feed: ZerodhaRequestDataStock,
    account_id: str = "zerodha-default",
    *,
    expected_user_id: str | None = None,
) -> ZerodhaExecutionIdentityAssuranceAdapter:
    return ZerodhaExecutionIdentityAssuranceAdapter(
        feed, account_id=account_id, expected_user_id=expected_user_id
    )


def create_zerodha_order_position_evidence_port(
    feed: ZerodhaRequestDataStock,
    account_id: str = "zerodha-default",
) -> ZerodhaOrderPositionEvidenceAdapter:
    return ZerodhaOrderPositionEvidenceAdapter(feed, account_id=account_id)
