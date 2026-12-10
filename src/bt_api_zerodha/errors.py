"""Official Zerodha Kite Connect v3 error taxonomy and `ZerodhaErrorTranslator`.

Grounded 1-to-1 in official Kite Connect v3 Response Structure & Exceptions documentation:
- `https://kite.trade/docs/connect/v3/response-structure/`
- `https://kite.trade/docs/connect/v3/exceptions/`
- `https://github.com/zerodha/pykiteconnect/blob/master/kiteconnect/exceptions.py`

Official Kite Connect v3 JSON envelopes:
1. Success:
   `{"status": "success", "data": ...}`
2. Error:
   `{"status": "error", "message": "Error message", "error_type": "TokenException"}`

Official Exception Classes & HTTP Status Codes:
- `TokenException` (HTTP 403): Expired or invalidated session (`access_token` / `api_key`).
- `PermissionException` (HTTP 403): Insufficient API permissions (e.g., Personal Free plan calling
  live `/quote*`, WebSocket, or `/instruments/historical/*`, or unregistered SEBI static IP).
- `UserException` (HTTP 400/403): User account / segment / TOTP restriction.
- `OrderException` (HTTP 400/200): OMS order placement/modify/cancel failure (RMS check, freeze
  limit, market protection / LPP band, market closed, order already cancelled/completed).
- `MarginException` (HTTP 400): Insufficient funds or margin shortfall.
- `HoldingException` (HTTP 400): Insufficient Demat holdings / CDSL TPIN authorisation required.
- `InputException` (HTTP 400): Missing or invalid parameters (`variety`, `tradingsymbol`, `tag`).
- `TooManyRequests` / `RateLimitException` (HTTP 429): Exceeded per-second or 400/min order limit.
- `NetworkException` (HTTP 502/503/504): `"The backend OMS is down and the API is unable to
  communicate with it"` -> **AMBIGUOUS on writes (`EXECUTION_UNKNOWN`, 0 retries!)**.
- `DataException` (HTTP 502): Bad/corrupt upstream OMS gateway response -> **AMBIGUOUS on writes
  (`EXECUTION_UNKNOWN`, 0 retries!)**.
- `GeneralException` (HTTP 500): `"Something unexpected went wrong"` -> **AMBIGUOUS on writes
  (`EXECUTION_UNKNOWN`, 0 retries!)**.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, ClassVar

from bt_api_base.adapter.errors import DeclarativeErrorTranslator
from bt_api_base.adapter.security import CredentialBinding, redact_sensitive_text
from bt_api_base.error import ErrorCategory, UnifiedError, UnifiedErrorCode
from bt_api_base.exceptions import RequestFailedError

__all__ = [
    "AMBIGUOUS_KITE_ERROR_TYPES",
    "AUTH_KITE_ERROR_TYPES",
    "KITE_ERROR_TYPE_MAP",
    "ZerodhaClassifiedError",
    "ZerodhaErrorTranslator",
    "classify_zerodha_error",
    "extract_zerodha_error_from_exception",
    "is_zerodha_payload_success",
    "redact_zerodha_sensitive_data",
]

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?i)(authorization[\"'\s:=]+token\s+)([^\s\"',}&]+)"),
    re.compile(
        r"(?i)(api_key|api_secret|access_token|request_token|refresh_token|public_token|checksum)"
        r"([\"'\s:=]+)([^\s\"',}&]+)"
    ),
)

KITE_ERROR_TYPE_MAP: dict[str, tuple[UnifiedErrorCode | None, str]] = {
    "": (None, "success"),
    "TokenException": (
        UnifiedErrorCode.SESSION_EXPIRED,
        "Expired or invalid Kite Connect session token",
    ),
    "PermissionException": (
        UnifiedErrorCode.PERMISSION_DENIED,
        "API permission denied (check paid Connect plan or SEBI static IP)",
    ),
    "UserException": (
        UnifiedErrorCode.PERMISSION_DENIED,
        "User account error",
    ),
    "OrderException": (
        UnifiedErrorCode.ORDER_ERROR,
        "Order placement, modification, or cancellation failed",
    ),
    "MarginException": (
        UnifiedErrorCode.INSUFFICIENT_MARGIN,
        "Insufficient funds or margin",
    ),
    "HoldingException": (
        UnifiedErrorCode.POSITION_NOT_FOUND,
        "Insufficient Demat holdings or authorisation required",
    ),
    "InputException": (
        UnifiedErrorCode.INVALID_PARAMETER,
        "Invalid or missing input parameters",
    ),
    "NetworkException": (
        UnifiedErrorCode.EXCHANGE_MAINTENANCE,
        "Backend OMS unreachable or gateway timeout",
    ),
    "DataException": (
        UnifiedErrorCode.INTERNAL_ERROR,
        "Malformed response from upstream OMS",
    ),
    "GeneralException": (
        UnifiedErrorCode.INTERNAL_ERROR,
        "Unexpected Kite Connect server error",
    ),
    "TooManyRequests": (
        UnifiedErrorCode.RATE_LIMIT_EXCEEDED,
        "Too many requests to Kite Connect API",
    ),
    "RateLimitException": (
        UnifiedErrorCode.RATE_LIMIT_EXCEEDED,
        "Too many requests to Kite Connect API",
    ),
}

AMBIGUOUS_KITE_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "NetworkException",
        "DataException",
        "GeneralException",
    }
)

AUTH_KITE_ERROR_TYPES: frozenset[str] = frozenset(
    {
        "TokenException",
    }
)


def redact_zerodha_sensitive_data(text: str, binding: CredentialBinding | None = None) -> str:
    """Scrub Kite `api_key:access_token`, `request_token`, `api_secret`, and `checksum`."""
    scrubbed = redact_sensitive_text(str(text), binding)
    for pat in _SECRET_PATTERNS:
        repl = r"\1***REDACTED***" if pat.groups == 2 else r"\1\2***REDACTED***"
        scrubbed = pat.sub(repl, scrubbed)
    return scrubbed


def _extract_error_type(payload: Mapping[str, Any]) -> str:
    return str(
        payload.get("error_type") or payload.get("errorType") or payload.get("code") or ""
    ).strip()


def _extract_error_message(payload: Mapping[str, Any]) -> str:
    return str(payload.get("message") or payload.get("error") or payload.get("msg") or "").strip()


def is_zerodha_payload_success(payload: Any) -> bool:
    """Return True iff `payload` is a successful Kite Connect v3 response envelope."""
    if not isinstance(payload, Mapping):
        return False
    if _extract_error_type(payload):
        return False
    raw_status = payload.get("status")
    if isinstance(raw_status, bool):
        return raw_status
    if raw_status is not None:
        norm = str(raw_status).strip().lower()
        if norm == "success":
            return True
        if norm in {"error", "fail", "failure", "false"}:
            return False
    return False


@dataclass(frozen=True, slots=True)
class ZerodhaClassifiedError:
    """Structured classification of a Kite Connect error envelope for read/write safety."""

    error_type: str
    message: str
    unified_code: UnifiedErrorCode
    definite_reject: bool
    execution_unknown: bool
    is_auth_error: bool
    is_permission_error: bool


class ZerodhaErrorTranslator(DeclarativeErrorTranslator):
    """Declarative L1 error translator for Zerodha Kite Connect v3 (`error_translator_ref`)."""

    CODE_FIELDS: ClassVar[tuple[str, ...]] = ("error_type", "errorType", "code")
    MESSAGE_FIELDS: ClassVar[tuple[str, ...]] = ("message", "error", "msg")
    ERROR_MAP: ClassVar[dict[Any, tuple[UnifiedErrorCode | None, str]]] = dict(KITE_ERROR_TYPE_MAP)
    normalize_code_to_str: ClassVar[bool] = True

    @classmethod
    def translate(cls, raw_error: dict[str, Any], venue: str = "ZERODHA") -> UnifiedError | None:
        if not isinstance(raw_error, Mapping):
            return UnifiedError(
                code=UnifiedErrorCode.INTERNAL_ERROR,
                category=ErrorCategory.SYSTEM,
                venue=venue,
                message="Malformed non-mapping Kite Connect response",
            )
        if is_zerodha_payload_success(raw_error):
            return None

        err_type = _extract_error_type(raw_error)
        msg = _extract_error_message(raw_error)
        msg_lower = msg.lower()
        msg_plain = msg_lower.replace("`", "")
        http_status = raw_error.get("http_status")

        if err_type == "TokenException" and (
            "invalid api_key" in msg_plain or "invalid checksum" in msg_plain
        ):
            code = UnifiedErrorCode.INVALID_API_KEY
            return UnifiedError(
                code=code,
                category=ErrorCategory.AUTH,
                venue=venue,
                message=msg or "Invalid Kite api_key or checksum",
                original_error=f"{err_type}: {msg}",
                context={"raw_response": dict(raw_error)},
            )

        if err_type == "OrderException":
            if "insufficient funds" in msg_plain or "required margin" in msg_plain:
                code = UnifiedErrorCode.INSUFFICIENT_MARGIN
            elif "order cannot be cancelled" in msg_plain or "not found" in msg_plain:
                code = UnifiedErrorCode.ORDER_NOT_FOUND
            elif "market is closed" in msg_plain or "after market" in msg_plain:
                code = UnifiedErrorCode.MARKET_CLOSED
            else:
                code = UnifiedErrorCode.ORDER_ERROR
            return UnifiedError(
                code=code,
                category=cls._get_category(code),
                venue=venue,
                message=msg or "Kite Connect order error",
                original_error=f"{err_type}: {msg}",
                context={"raw_response": dict(raw_error)},
            )

        if err_type == "InputException":
            if "invalid tradingsymbol" in msg_plain or "instrument" in msg_plain:
                code = UnifiedErrorCode.INVALID_SYMBOL
            elif "order_id" in msg_plain and "not found" in msg_plain:
                code = UnifiedErrorCode.ORDER_NOT_FOUND
            else:
                code = UnifiedErrorCode.INVALID_PARAMETER
            return UnifiedError(
                code=code,
                category=cls._get_category(code),
                venue=venue,
                message=msg or "Kite Connect input validation error",
                original_error=f"{err_type}: {msg}",
                context={"raw_response": dict(raw_error)},
            )

        if err_type in cls.ERROR_MAP:
            mapped_code, default_msg = cls.ERROR_MAP[err_type]
            if mapped_code is None:
                return None
            return UnifiedError(
                code=mapped_code,
                category=cls._get_category(mapped_code),
                venue=venue,
                message=msg or default_msg,
                original_error=f"{err_type}: {msg or default_msg}",
                context={"raw_response": dict(raw_error)},
            )

        if (
            isinstance(http_status, int) and http_status == 429
        ) or "too many requests" in msg_plain:
            inferred = UnifiedErrorCode.RATE_LIMIT_EXCEEDED
        elif "insufficient permission" in msg_plain or "static ip" in msg_plain:
            inferred = UnifiedErrorCode.PERMISSION_DENIED
        elif "access_token" in msg_plain or "api_key" in msg_plain:
            inferred = UnifiedErrorCode.INVALID_API_KEY
        elif isinstance(http_status, int) and http_status in cls.HTTP_STATUS_MAP:
            inferred, default_http_msg = cls.HTTP_STATUS_MAP[http_status]
            msg = msg or default_http_msg
        else:
            inferred = UnifiedErrorCode.API_ERROR

        return UnifiedError(
            code=inferred,
            category=cls._get_category(inferred),
            venue=venue,
            message=msg or "Zerodha Kite Connect API error",
            original_error=f"{err_type or 'KITE_ERR'}: {msg}",
            context={"raw_response": dict(raw_error)},
        )


def classify_zerodha_error(
    payload: Any,
    *,
    http_status: int | None = None,
    binding: CredentialBinding | None = None,
) -> ZerodhaClassifiedError | None:
    """Classify a failed Kite Connect payload into `definite_reject` vs `execution_unknown`."""
    if not isinstance(payload, Mapping) or is_zerodha_payload_success(payload):
        return None
    enriched = dict(payload)
    if http_status is not None and "http_status" not in enriched:
        enriched["http_status"] = http_status
    translated = ZerodhaErrorTranslator.translate(enriched, "ZERODHA")
    if translated is None:
        return None
    err_type = _extract_error_type(payload) or translated.code.name
    is_5xx = http_status is not None and (int(http_status) >= 500 or int(http_status) == 408)
    is_ambiguous = (err_type in AMBIGUOUS_KITE_ERROR_TYPES) or is_5xx
    is_auth = (err_type in AUTH_KITE_ERROR_TYPES) or translated.category == ErrorCategory.AUTH
    is_perm = (
        err_type == "PermissionException" or translated.code == UnifiedErrorCode.PERMISSION_DENIED
    )
    safe_msg = redact_zerodha_sensitive_data(translated.message, binding)
    return ZerodhaClassifiedError(
        error_type=err_type,
        message=safe_msg,
        unified_code=translated.code,
        definite_reject=not is_ambiguous,
        execution_unknown=is_ambiguous,
        is_auth_error=is_auth,
        is_permission_error=is_perm,
    )


def extract_zerodha_error_from_exception(
    exc: RequestFailedError,
    *,
    binding: CredentialBinding | None = None,
) -> ZerodhaClassifiedError | None:
    """Extract Kite JSON `{"status": "error", "error_type": ...}` from `RequestFailedError`."""
    raw_text = str(exc).strip()
    sc = getattr(exc, "status_code", None)
    idx = raw_text.find("{")
    if idx >= 0:
        try:
            parsed = json.loads(raw_text[idx:])
        except Exception:
            parsed = None
        if isinstance(parsed, Mapping):
            classified = classify_zerodha_error(
                parsed,
                http_status=int(sc) if isinstance(sc, int) else None,
                binding=binding,
            )
            if classified is not None:
                return classified
    if sc == 429 or "too many requests" in raw_text.lower():
        return ZerodhaClassifiedError(
            error_type="TooManyRequests",
            message=redact_zerodha_sensitive_data(raw_text, binding),
            unified_code=UnifiedErrorCode.RATE_LIMIT_EXCEEDED,
            definite_reject=True,
            execution_unknown=False,
            is_auth_error=False,
            is_permission_error=False,
        )
    return None
