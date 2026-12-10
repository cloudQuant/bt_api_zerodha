"""Official Zerodha Kite Connect v3 OAuth login, SHA-256 session checksums, headers & token rules.

Grounded verbatim in official Kite Connect v3 User & Postbacks documentation:
- `https://kite.trade/docs/connect/v3/user/`
- `https://kite.trade/docs/connect/v3/postbacks/`
- `https://kite.trade/docs/connect/v3/websocket/`

Fixes legacy `auth.py` defects:
1. Legacy `SANDBOX_BASE_URL == LIVE_BASE_URL == "https://api.kite.trade"` is eliminated;
   `resolve_base_url` routes `paper=True` to `https://mock.kite.local` and rejects `sandbox`/`uat`.
2. Legacy `validate_credentials(access_token=...)` only checked `if not access_token:` and built
   `"Authorization": f"token {access_token}"` WITHOUT `api_key:` and WITHOUT `X-Kite-Version: 3`!
   Official Kite Connect v3 mandates:
   - `X-Kite-Version: 3`
   - `Authorization: token {api_key}:{access_token}`
   Both `api_key` (min 4 printable non-colon/non-whitespace chars) and `access_token` (min 8
   printable non-colon/non-whitespace chars) are strictly validated.
3. Full OAuth handshake & Postback checksum support:
   - `build_kite_login_url`: `https://kite.zerodha.com/connect/login?v=3&api_key=xxx[&redirect_params=...]`
   - `extract_request_token_from_redirect`: validates `status=success` and extracts `request_token`
   - `compute_kite_checksum`: `SHA-256(api_key + token + api_secret)` for `POST /session/token` and
     `POST /session/refresh_token`
   - `verify_postback_checksum`: constant-time `SHA-256(order_id + order_timestamp + api_secret)`
   - `is_token_expired_by_ist_flush`: daily `06:00:00 IST` (`Asia/Kolkata`) regulatory session flush
"""

from __future__ import annotations

import hashlib
import hmac
import re
from collections.abc import Mapping
from datetime import datetime, time, timedelta
from typing import Any
from urllib.parse import parse_qs, urlencode, urlparse
from zoneinfo import ZoneInfo

from bt_api_base.adapter.security import (
    CredentialBinding,
    CredentialSlotSpec,
    extract_credentials_from_kwargs,
)
from bt_api_base.contracts.errors import ContractError

from bt_api_zerodha.environment import (
    ZerodhaEnvironment,
    parse_zerodha_environment,
    resolve_endpoint_profile,
)

KITE_API_VERSION = "3"
_IST = ZoneInfo("Asia/Kolkata")
_DAILY_FLUSH_TIME_IST = time(6, 0, 0)
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_API_KEY_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_TOKEN_RE = re.compile(r"^[A-Za-z0-9._~+/-]{8,512}={0,2}$")

ZERODHA_CREDENTIAL_SLOTS: tuple[CredentialSlotSpec, ...] = (
    CredentialSlotSpec("api_key", ("kite_api_key", "public_key", "apikey"), secret=True),
    CredentialSlotSpec("api_secret", ("kite_api_secret", "secret", "secret_key"), secret=True),
    CredentialSlotSpec("access_token", ("kite_access_token", "auth_token", "token"), secret=True),
    CredentialSlotSpec("request_token", ("kite_request_token",), secret=True),
    CredentialSlotSpec("refresh_token", ("kite_refresh_token",), secret=True),
    CredentialSlotSpec("public_token", ("kite_public_token",), secret=True),
    CredentialSlotSpec("user_id", ("client_id", "userid", "zerodha_user_id"), secret=False),
)

__all__ = [
    "KITE_API_VERSION",
    "ZERODHA_CREDENTIAL_SLOTS",
    "build_kite_headers",
    "build_kite_login_url",
    "build_kite_ws_url",
    "build_refresh_token_form",
    "build_session_token_form",
    "compute_kite_checksum",
    "compute_postback_checksum",
    "extract_request_token_from_redirect",
    "extract_zerodha_credentials",
    "has_refreshable_kite_session",
    "has_usable_kite_session",
    "is_token_expired_by_ist_flush",
    "next_ist_daily_flush_expiry",
    "resolve_base_url",
    "validate_api_key",
    "validate_credentials",
    "validate_no_control_chars",
    "verify_postback_checksum",
]


def validate_no_control_chars(value: str, *, field_name: str) -> str:
    """Reject CR/LF/NUL/control characters to prevent HTTP header or URL injection."""
    if _CONTROL_CHAR_RE.search(value):
        raise ContractError(f"[ZERODHA] {field_name} contains illegal control characters")
    return value


def validate_api_key(raw_api_key: str) -> str:
    """Validate Kite Connect `api_key` format (4..64 alphanumeric/`_`/`-` chars, no colons)."""
    raw = validate_no_control_chars(str(raw_api_key or ""), field_name="api_key")
    cleaned = raw.strip()
    if not cleaned:
        raise ContractError("[ZERODHA] api_key must not be empty")
    if not _API_KEY_RE.match(cleaned):
        raise ContractError(
            "[ZERODHA] Invalid api_key format: expected 4..64 alphanumeric/'_'/'-' characters"
        )
    return cleaned


def _strip_token_prefix(raw_token: str) -> str:
    raw = validate_no_control_chars(str(raw_token or ""), field_name="access_token")
    cleaned = raw.strip()
    while cleaned.lower().startswith("token "):
        cleaned = cleaned[6:].strip()
    return cleaned


def validate_credentials(
    *,
    api_key: str | None = None,
    access_token: str | None = None,
) -> tuple[str, str]:
    """Validate `(api_key, access_token)` pair for Kite Connect v3 `Authorization: token k:t`.

    Accepts either:
    - Explicit `api_key` + `access_token`, or
    - Combined `access_token="api_key:access_token"` when `api_key` is omitted or matches prefix.
    Rejects bare `access_token` without `api_key`, whitespace, colons inside individual components,
    or malformed short placeholder strings.
    """
    raw_tok = _strip_token_prefix(str(access_token or ""))
    if not raw_tok:
        raise ContractError("[ZERODHA] access_token must not be empty")

    derived_key: str | None = None
    pure_token = raw_tok
    if ":" in raw_tok:
        parts = raw_tok.split(":")
        if len(parts) != 2:
            raise ContractError(
                "[ZERODHA] Malformed combined token; expected 'api_key:access_token'"
            )
        derived_key, pure_token = parts[0].strip(), parts[1].strip()

    raw_key_input = validate_no_control_chars(str(api_key or ""), field_name="api_key")
    eff_key_raw = raw_key_input.strip()
    if eff_key_raw and derived_key and eff_key_raw != derived_key:
        raise ContractError(
            "[ZERODHA] Conflicting api_key between explicit api_key and 'api_key:access_token'"
        )
    eff_key = validate_api_key(eff_key_raw or (derived_key or ""))

    if not pure_token:
        raise ContractError("[ZERODHA] access_token component must not be empty")
    if not _TOKEN_RE.match(pure_token):
        raise ContractError(
            "[ZERODHA] Invalid access_token format: expected 8..512 URL/base64-safe characters"
        )
    return eff_key, pure_token


def resolve_base_url(
    paper: bool = True,
    *,
    environment: str | None = None,
) -> str:
    """Resolve validated Kite Connect v3 REST base URL (`live` vs isolated `paper` mock host)."""
    env = parse_zerodha_environment(environment, paper=paper if environment is None else None)
    return resolve_endpoint_profile(env).rest_base_url


def extract_zerodha_credentials(kwargs: dict[str, Any]) -> CredentialBinding:
    """Extract and scrub all Zerodha Kite Connect v3 credential slots from mutable `kwargs`."""
    binding = extract_credentials_from_kwargs("ZERODHA", kwargs, ZERODHA_CREDENTIAL_SLOTS)
    raw_access = str(binding.extra_secrets.get("access_token") or "")
    if raw_access.strip():
        stripped = _strip_token_prefix(raw_access)
        if stripped.count(":") == 1 and not binding.api_key:
            lhs, rhs = stripped.split(":", 1)
            if lhs.strip() and rhs.strip():
                extra = dict(binding.extra_secrets)
                extra["access_token"] = rhs.strip()
                return CredentialBinding(
                    venue="ZERODHA",
                    api_key=lhs.strip(),
                    api_secret=binding.api_secret,
                    passphrase=binding.passphrase,
                    extra_secrets=extra,
                    public_metadata=dict(binding.public_metadata),
                )
    return binding


def _resolve_binding_api_key(binding: CredentialBinding | None) -> str:
    if binding is None:
        return ""
    val = binding.api_key or getattr(binding, "public_key", None) or ""
    return str(val)


def _resolve_binding_api_secret(binding: CredentialBinding | None) -> str:
    if binding is None:
        return ""
    val = binding.api_secret or getattr(binding, "private_key", None) or ""
    return str(val)


def _get_extra_secret(binding: CredentialBinding | None, key: str) -> str:
    if binding is None:
        return ""
    val = binding.extra_secrets.get(key)
    if not val and key == "access_token":
        for alias in ("kite_access_token", "auth_token", "token"):
            cand = binding.extra_secrets.get(alias)
            if cand:
                val = cand
                break
    return str(val or "")


def has_usable_kite_session(binding: CredentialBinding | None) -> bool:
    """Return True iff `binding` holds a valid `(api_key, access_token)` Kite Connect v3 session."""
    if binding is None:
        return False
    raw_access = _get_extra_secret(binding, "access_token")
    if not raw_access.strip():
        return False
    try:
        validate_credentials(api_key=_resolve_binding_api_key(binding), access_token=raw_access)
    except ContractError:
        return False
    return True


def has_refreshable_kite_session(binding: CredentialBinding | None) -> bool:
    """Return True iff `binding` holds `api_key`, `api_secret`, and `refresh_token`."""
    raw_key = _resolve_binding_api_key(binding)
    raw_sec = _resolve_binding_api_secret(binding)
    raw_ref = _get_extra_secret(binding, "refresh_token")
    if binding is None or not raw_key or not raw_sec or not raw_ref.strip():
        return False
    try:
        validate_api_key(raw_key)
        validate_no_control_chars(raw_sec, field_name="api_secret")
        validate_no_control_chars(raw_ref, field_name="refresh_token")
    except ContractError:
        return False
    return bool(raw_sec.strip())


def build_kite_login_url(
    api_key: str,
    *,
    redirect_params: Mapping[str, str] | str | None = None,
    environment: ZerodhaEnvironment = "live",
) -> str:
    """Build official Kite Connect v3 OAuth login URL.

    Official format (`https://kite.trade/docs/connect/v3/user/`):
    `https://kite.zerodha.com/connect/login?v=3&api_key=xxx[&redirect_params=some%3DX%26more%3DY]`
    """
    clean_key = validate_api_key(api_key)
    profile = resolve_endpoint_profile(environment)
    query: dict[str, str] = {
        "v": KITE_API_VERSION,
        "api_key": clean_key,
    }
    if redirect_params is not None:
        if isinstance(redirect_params, Mapping):
            encoded_rp = urlencode(
                {
                    validate_no_control_chars(str(k), field_name="redirect_param_key").strip(): (
                        validate_no_control_chars(str(v), field_name="redirect_param_val").strip()
                    )
                    for k, v in redirect_params.items()
                }
            )
        else:
            encoded_rp = validate_no_control_chars(
                str(redirect_params), field_name="redirect_params"
            ).strip()
        if encoded_rp:
            query["redirect_params"] = encoded_rp
    return f"{profile.login_url}?{urlencode(query)}"


def extract_request_token_from_redirect(redirect_url: str) -> dict[str, str]:
    """Extract and validate `request_token` from the OAuth callback URL after Kite login."""
    raw = validate_no_control_chars(str(redirect_url or ""), field_name="redirect_url").strip()
    if not raw:
        raise ContractError("[ZERODHA] redirect_url must not be empty")
    parsed = urlparse(raw)
    qs = parse_qs(parsed.query)

    status_vals = qs.get("status") or []
    if status_vals and str(status_vals[0]).strip().lower() != "success":
        msg = (qs.get("message") or ["login failed"])[0]
        raise ContractError(f"[ZERODHA] Kite OAuth redirect reported failure status: {msg}")

    req_vals = qs.get("request_token") or []
    raw_req = (
        validate_no_control_chars(str(req_vals[0]), field_name="request_token") if req_vals else ""
    )
    req_tok = raw_req.strip()
    if not req_tok or not _TOKEN_RE.match(req_tok):
        raise ContractError(
            "[ZERODHA] Missing or malformed 'request_token' in Kite OAuth redirect URL"
        )

    out: dict[str, str] = {"request_token": req_tok}
    action_vals = qs.get("action") or []
    if action_vals and str(action_vals[0]).strip():
        out["action"] = validate_no_control_chars(str(action_vals[0]), field_name="action").strip()
    type_vals = qs.get("type") or []
    if type_vals and str(type_vals[0]).strip():
        out["type"] = validate_no_control_chars(str(type_vals[0]), field_name="type").strip()
    return out


def compute_kite_checksum(
    *,
    api_key: str,
    token: str,
    api_secret: str,
) -> str:
    """Compute official Kite Connect v3 SHA-256 checksum: `SHA256(api_key + token + api_secret)`.

    Used for:
    - `POST /session/token` where `token = request_token`
    - `POST /session/refresh_token` where `token = refresh_token`
    """
    clean_key = validate_api_key(api_key)
    clean_tok = validate_no_control_chars(str(token or ""), field_name="token").strip()
    clean_sec = validate_no_control_chars(str(api_secret or ""), field_name="api_secret").strip()
    if not clean_tok or not _TOKEN_RE.match(clean_tok):
        raise ContractError("[ZERODHA] Invalid request_token / refresh_token for checksum")
    if len(clean_sec) < 4:
        raise ContractError("[ZERODHA] api_secret must be at least 4 characters")
    material = f"{clean_key}{clean_tok}{clean_sec}".encode()
    return hashlib.sha256(material).hexdigest()


def build_session_token_form(
    *,
    api_key: str,
    request_token: str,
    api_secret: str,
) -> dict[str, str]:
    """Build official form-encoded payload for `POST /session/token`."""
    checksum = compute_kite_checksum(
        api_key=api_key,
        token=request_token,
        api_secret=api_secret,
    )
    return {
        "api_key": validate_api_key(api_key),
        "request_token": request_token.strip(),
        "checksum": checksum,
    }


def build_refresh_token_form(
    *,
    api_key: str,
    refresh_token: str,
    api_secret: str,
) -> dict[str, str]:
    """Build official form-encoded payload for `POST /session/refresh_token`."""
    checksum = compute_kite_checksum(
        api_key=api_key,
        token=refresh_token,
        api_secret=api_secret,
    )
    return {
        "api_key": validate_api_key(api_key),
        "refresh_token": refresh_token.strip(),
        "checksum": checksum,
    }


def compute_postback_checksum(
    *,
    order_id: str,
    order_timestamp: str,
    api_secret: str,
) -> str:
    """Compute official Postback checksum: `SHA256(order_id + order_timestamp + api_secret)`."""
    oid = validate_no_control_chars(str(order_id or ""), field_name="order_id").strip()
    ots = validate_no_control_chars(
        str(order_timestamp or ""), field_name="order_timestamp"
    ).strip()
    sec = validate_no_control_chars(str(api_secret or ""), field_name="api_secret").strip()
    if not oid or not ots or not sec:
        raise ContractError(
            "[ZERODHA] order_id, order_timestamp, and api_secret are required for postback checksum"
        )
    return hashlib.sha256(f"{oid}{ots}{sec}".encode()).hexdigest()


def verify_postback_checksum(
    payload: Mapping[str, Any],
    *,
    api_secret: str,
) -> bool:
    """Verify incoming Kite Postback WebHook JSON payload using constant-time SHA-256 comparison."""
    raw_rec = str(payload.get("checksum") or "")
    raw_oid = str(payload.get("order_id") or "")
    raw_ots = str(payload.get("order_timestamp") or "")
    if any(_CONTROL_CHAR_RE.search(s) for s in (raw_rec, raw_oid, raw_ots, str(api_secret or ""))):
        return False
    received = raw_rec.strip().lower()
    oid = raw_oid.strip()
    ots = raw_ots.strip()
    if not received or not oid or not ots or not str(api_secret or "").strip():
        return False
    try:
        expected = compute_postback_checksum(
            order_id=oid,
            order_timestamp=ots,
            api_secret=api_secret,
        )
    except ContractError:
        return False
    return hmac.compare_digest(received, expected.lower())


def build_kite_headers(
    binding: CredentialBinding | None,
    *,
    include_authorization: bool = True,
    accept: str = "application/json",
    extra_headers: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Build official Kite Connect v3 headers (`X-Kite-Version: 3` + `Authorization: token k:t`)."""
    headers: dict[str, str] = {
        "X-Kite-Version": KITE_API_VERSION,
        "Accept": validate_no_control_chars(accept, field_name="Accept"),
        "User-Agent": "bt_api_zerodha/1.0 (+kiteconnect-v3)",
    }
    if include_authorization:
        if binding is None:
            raise ContractError("[ZERODHA] Missing CredentialBinding for authenticated request")
        raw_access = _get_extra_secret(binding, "access_token")
        clean_key, clean_token = validate_credentials(
            api_key=_resolve_binding_api_key(binding),
            access_token=raw_access,
        )
        headers["Authorization"] = f"token {clean_key}:{clean_token}"

    if extra_headers:
        for k, v in extra_headers.items():
            ck = validate_no_control_chars(str(k), field_name="header_name").strip()
            cv = validate_no_control_chars(str(v), field_name=ck or "header_value").strip()
            if not ck:
                raise ContractError("[ZERODHA] Header name must not be empty")
            headers[ck] = cv
    return headers


def build_kite_ws_url(
    ws_base_url: str,
    binding: CredentialBinding | None,
    *,
    uid: str | None = None,
) -> str:
    """Build official Kite Connect v3 WebSocket connection URL.

    Official spec (`https://kite.trade/docs/connect/v3/websocket/`):
    `wss://ws.kite.trade?api_key=xxx&access_token=xxxx`
    """
    if binding is None:
        raise ContractError("[ZERODHA] WebSocket connection requires CredentialBinding")
    raw_access = _get_extra_secret(binding, "access_token")
    clean_key, clean_token = validate_credentials(
        api_key=_resolve_binding_api_key(binding),
        access_token=raw_access,
    )
    base = (
        validate_no_control_chars(str(ws_base_url or ""), field_name="ws_url").strip().rstrip("/")
    )
    params: dict[str, str] = {
        "api_key": clean_key,
        "access_token": clean_token,
    }
    if uid is not None:
        clean_uid = validate_no_control_chars(str(uid), field_name="uid").strip()
        if clean_uid:
            params["uid"] = clean_uid
    sep = "&" if "?" in base else "?"
    return f"{base}{sep}{urlencode(params)}"


def next_ist_daily_flush_expiry(issued_at_utc: datetime) -> datetime:
    """Compute official Zerodha daily regulatory token flush boundary (`06:00:00 IST`).

    Kite Connect `access_token` sessions are flushed daily around 06:00 AM IST before market open.
    """
    if issued_at_utc.tzinfo is None:
        raise ContractError("[ZERODHA] issued_at_utc must be timezone-aware")
    issued_ist = issued_at_utc.astimezone(_IST)
    same_day_flush = datetime.combine(issued_ist.date(), _DAILY_FLUSH_TIME_IST, tzinfo=_IST)
    target_flush = (
        same_day_flush if issued_ist < same_day_flush else same_day_flush + timedelta(days=1)
    )
    return target_flush.astimezone(issued_at_utc.tzinfo)


def is_token_expired_by_ist_flush(
    issued_at_utc: datetime,
    *,
    now_utc: datetime,
) -> bool:
    """Return True if `now_utc` has crossed Zerodha's daily `06:00:00 IST` token flush boundary."""
    if now_utc.tzinfo is None:
        raise ContractError("[ZERODHA] now_utc must be timezone-aware")
    return now_utc >= next_ist_daily_flush_expiry(issued_at_utc)
