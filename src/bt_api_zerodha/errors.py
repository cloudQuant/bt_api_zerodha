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
    "redact_zerodha_structure",
]

_SENSITIVE_DICT_KEYS: frozenset[str] = frozenset(
    {
        "api_key",
        "apikey",
        "api_secret",
        "apisecret",
        "access_token",
        "accesstoken",
        "request_token",
        "requesttoken",
        "refresh_token",
        "refreshtoken",
        "public_token",
        "publictoken",
        "enctoken",
        "checksum",
        "authorization",
        "password",
        "secret",
        "token",
    }
)

_SECRET_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"(?i)(authorization(?:[\"'\s:=]|%3[aAdD]|%20)+(?:token|bearer)(?:\s|%20)+)"
        r"((?:(?!%26|%22|%27)[^\s\"',}&])+)"
    ),
    re.compile(
        r"(?i)(\btoken(?:\s|%20)+[A-Za-z0-9_-]{4,64}(?::|%3[aA]))"
        r"((?:(?!%26|%22|%27)[^\s\"',}&])+)"
    ),
    re.compile(
        r"(?i)(api_key|api_secret|access_token|request_token|refresh_token|"
        r"public_token|enctoken|checksum|password|secret)"
        r"((?:[\"'\s:=]|%3[dD])+)((?:(?!%26|%22|%27)[^\s\"',}&])+)"
    ),
)

_HTTP_STATUS_TEXT_RE = re.compile(r"\bHTTP[\s_:/=-]*([1-5]\d{2})\b", re.IGNORECASE)

_INVALID_SYMBOL_PHRASES: tuple[str, ...] = (
    "invalid tradingsymbol",
    "unknown tradingsymbol",
    "invalid instrument",
    "unknown instrument",
    "invalid symbol",
    "unknown symbol",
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


def redact_zerodha_structure(value: Any, binding: CredentialBinding | None = None) -> Any:
    """Recursively scrub sensitive keys and secret patterns in nested dicts/lists/strings."""
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            norm_key = key_str.strip().lower().replace("-", "_")
            if norm_key in _SENSITIVE_DICT_KEYS:
                out[key_str] = "***REDACTED***"
            else:
                out[key_str] = redact_zerodha_structure(v, binding)
        return out
    if isinstance(value, list):
        return [redact_zerodha_structure(item, binding) for item in value]
    if isinstance(value, tuple):
        return tuple(redact_zerodha_structure(item, binding) for item in value)
    if isinstance(value, str):
        return redact_zerodha_sensitive_data(value, binding)
    return value


def _coerce_http_status(raw_status: Any) -> int | None:
    if raw_status is None or isinstance(raw_status, bool):
        return None
    if isinstance(raw_status, int):
        return raw_status
    text = str(raw_status).strip()
    if text.isdigit():
        return int(text)
    return None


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
        raw_msg = _extract_error_message(raw_error)
        msg_lower = raw_msg.lower()
        msg_plain = msg_lower.replace("`", "")
        safe_msg = redact_zerodha_sensitive_data(raw_msg)
        safe_raw = redact_zerodha_structure(dict(raw_error))
        http_status = _coerce_http_status(raw_error.get("http_status"))

        if err_type == "TokenException" and (
            "invalid api_key" in msg_plain or "invalid checksum" in msg_plain
        ):
            code = UnifiedErrorCode.INVALID_API_KEY
            return UnifiedError(
                code=code,
                category=ErrorCategory.AUTH,
                venue=venue,
                message=safe_msg or "Invalid Kite api_key or checksum",
                original_error=f"{err_type}: {safe_msg}",
                context={"raw_response": safe_raw},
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
                message=safe_msg or "Kite Connect order error",
                original_error=f"{err_type}: {safe_msg}",
                context={"raw_response": safe_raw},
            )

        if err_type == "InputException":
            if any(phrase in msg_plain for phrase in _INVALID_SYMBOL_PHRASES):
                code = UnifiedErrorCode.INVALID_SYMBOL
            elif "order_id" in msg_plain and "not found" in msg_plain:
                code = UnifiedErrorCode.ORDER_NOT_FOUND
            else:
                code = UnifiedErrorCode.INVALID_PARAMETER
            return UnifiedError(
                code=code,
                category=cls._get_category(code),
                venue=venue,
                message=safe_msg or "Kite Connect input validation error",
                original_error=f"{err_type}: {safe_msg}",
                context={"raw_response": safe_raw},
            )

        if err_type and err_type in cls.ERROR_MAP:
            mapped_code, default_msg = cls.ERROR_MAP[err_type]
            if mapped_code is None:
                return None
            return UnifiedError(
                code=mapped_code,
                category=cls._get_category(mapped_code),
                venue=venue,
                message=safe_msg or default_msg,
                original_error=f"{err_type}: {safe_msg or default_msg}",
                context={"raw_response": safe_raw},
            )

        # CRITICAL: HTTP 5xx / 408 upstream gateway errors MUST take precedence over
        # generic substring heuristics ("access_token" / "api_key") so ambiguous post-wire
        # failures never downgrade into definite auth rejects!
        if http_status is not None and (http_status >= 500 or http_status == 408):
            if http_status in {502, 503, 504}:
                inferred = UnifiedErrorCode.EXCHANGE_MAINTENANCE
                default_5xx = "Upstream Kite Connect gateway unavailable"
            elif http_status in cls.HTTP_STATUS_MAP:
                inferred, default_5xx = cls.HTTP_STATUS_MAP[http_status]
            else:
                inferred = UnifiedErrorCode.INTERNAL_ERROR
                default_5xx = "Kite Connect server error"
            safe_msg = safe_msg or default_5xx
        elif (http_status == 429) or "too many requests" in msg_plain:
            inferred = UnifiedErrorCode.RATE_LIMIT_EXCEEDED
        elif "insufficient permission" in msg_plain or "static ip" in msg_plain:
            inferred = UnifiedErrorCode.PERMISSION_DENIED
        elif "access_token" in msg_plain or "api_key" in msg_plain:
            inferred = UnifiedErrorCode.INVALID_API_KEY
        elif http_status is not None and http_status in cls.HTTP_STATUS_MAP:
            inferred, default_http_msg = cls.HTTP_STATUS_MAP[http_status]
            safe_msg = safe_msg or default_http_msg
        else:
            inferred = UnifiedErrorCode.API_ERROR

        return UnifiedError(
            code=inferred,
            category=cls._get_category(inferred),
            venue=venue,
            message=safe_msg or "Zerodha Kite Connect API error",
            original_error=f"{err_type or 'KITE_ERR'}: {safe_msg}",
            context={"raw_response": safe_raw},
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
    eff_status = (
        _coerce_http_status(http_status)
        if http_status is not None
        else _coerce_http_status(payload.get("http_status"))
    )
    enriched = dict(payload)
    if eff_status is not None:
        enriched["http_status"] = eff_status
    translated = ZerodhaErrorTranslator.translate(enriched, "ZERODHA")
    if translated is None:
        return None
    err_type = _extract_error_type(payload) or translated.code.name
    is_5xx = eff_status is not None and (eff_status >= 500 or eff_status == 408)
    is_ambiguous = (err_type in AMBIGUOUS_KITE_ERROR_TYPES) or is_5xx
    is_auth = (not is_ambiguous) and (
        (err_type in AUTH_KITE_ERROR_TYPES) or translated.category == ErrorCategory.AUTH
    )
    is_perm = (not is_ambiguous) and (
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
    sc = _coerce_http_status(getattr(exc, "status_code", None))
    if sc is None:
        match = _HTTP_STATUS_TEXT_RE.search(raw_text)
        if match is not None:
            sc = int(match.group(1))

    decoder = json.JSONDecoder()
    search_pos = 0
    while True:
        idx = raw_text.find("{", search_pos)
        if idx < 0:
            break
        try:
            parsed, _end = decoder.raw_decode(raw_text[idx:])
        except Exception:
            search_pos = idx + 1
            continue
        if isinstance(parsed, Mapping):
            classified = classify_zerodha_error(
                parsed,
                http_status=sc,
                binding=binding,
            )
            if classified is not None:
                return classified
        break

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
    if sc is not None and (sc >= 500 or sc == 408):
        return ZerodhaClassifiedError(
            error_type=f"HTTP_{sc}",
            message=redact_zerodha_sensitive_data(raw_text, binding),
            unified_code=(
                UnifiedErrorCode.EXCHANGE_MAINTENANCE
                if sc in {502, 503, 504}
                else UnifiedErrorCode.INTERNAL_ERROR
            ),
            definite_reject=False,
            execution_unknown=True,
            is_auth_error=False,
            is_permission_error=False,
        )
    return None
