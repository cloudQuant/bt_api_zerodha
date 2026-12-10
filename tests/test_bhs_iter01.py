"""Offline regression suite for Iteration 01 BugHunter & Security Audit (`BHS-01`..`BHS-10`)."""

from __future__ import annotations

import uuid
from urllib.parse import quote

import pytest
from bt_api_base.adapter.security import CredentialBinding
from bt_api_base.contracts.errors import ContractError

from bt_api_zerodha.auth import (
    build_kite_headers,
    compute_kite_checksum,
    extract_zerodha_credentials,
    has_usable_kite_session,
    validate_api_key,
    validate_credentials,
    verify_postback_checksum,
)
from bt_api_zerodha.environment import (
    LIVE_REST_BASE_URL,
    LIVE_WS_URL,
    resolve_endpoint_profile,
    validate_environment_url,
)
from bt_api_zerodha.exchange_data import ZerodhaExchangeDataStock
from bt_api_zerodha.websocket import ZerodhaMarketStream


def _ephemeral_creds() -> tuple[str, str, str]:
    return (
        f"k_{uuid.uuid4().hex[:10]}",
        f"s_{uuid.uuid4().hex[:12]}",
        f"a_{uuid.uuid4().hex[:16]}",
    )


# ── BHS-01: Host Allowlist, Base-URL Sanitization, Path Segment & Auth Hardening ──
def test_bhs01_live_host_allowlist_and_base_url_sanitization() -> None:
    untrusted_rest = LIVE_REST_BASE_URL.replace("api.kite.trade", "untrusted-node.example.org")
    untrusted_wss = LIVE_WS_URL.replace("ws.kite.trade", "untrusted-node.example.org")

    with pytest.raises(ContractError, match="Untrusted live"):
        validate_environment_url("live", untrusted_rest)

    with pytest.raises(ContractError, match="Untrusted Kite WebSocket host"):
        ZerodhaMarketStream(wss_url=untrusted_wss)

    assert (
        validate_environment_url("live", untrusted_rest, allow_custom_host=True) == untrusted_rest
    )
    custom_prof = resolve_endpoint_profile(
        "live",
        custom_rest_url=untrusted_rest,
        allow_custom_host=True,
    )
    assert custom_prof.rest_base_url == untrusted_rest

    crlf = chr(13) + chr(10)
    lf = chr(10)
    for bad_url in (
        LIVE_REST_BASE_URL.replace("://", "://acct@"),
        f"{LIVE_REST_BASE_URL}?extra=1",
        f"{LIVE_REST_BASE_URL}#section",
        LIVE_REST_BASE_URL + crlf,
    ):
        with pytest.raises(ContractError):
            validate_environment_url("live", bad_url)

    for bad_wss in (
        LIVE_WS_URL.replace("://", "://acct@"),
        f"{LIVE_WS_URL}?pre=1",
        f"{LIVE_WS_URL}#section",
        LIVE_WS_URL + lf,
    ):
        with pytest.raises(ContractError):
            ZerodhaMarketStream(wss_url=bad_wss)


def test_bhs01_rest_path_segment_and_placeholder_guards() -> None:
    ex_data = ZerodhaExchangeDataStock(environment="paper")

    with pytest.raises(ContractError, match="placeholder"):
        ex_data.get_rest_path("get_order_history")

    with pytest.raises(ContractError, match="Missing required path parameter"):
        ex_data.get_rest_path("modify_order", variety="regular")

    enc_dot = quote(".", safe="")
    enc_up = enc_dot + enc_dot
    enc_sep = quote("/", safe="")
    for bad_oid in (
        ".",
        "..",
        enc_up,
        f"123{enc_sep}orders",
        "123/sub",
        "123?flag=1",
        "123#part",
        "123" + chr(10),
        True,
        "",
    ):
        with pytest.raises(ContractError):
            ex_data.get_rest_path("get_order_history", order_id=bad_oid)

    assert (
        ex_data.get_rest_path("modify_order", variety="regular", order_id="220303000308932")
        == "/orders/regular/220303000308932"
    )


def test_bhs01_pre_strip_control_chars_and_standard_credential_binding_fallback() -> None:
    key_id, sec_id, acc_id = _ephemeral_creds()
    crlf = chr(13) + chr(10)
    lf = chr(10)
    cr = chr(13)

    with pytest.raises(ContractError, match="control characters"):
        validate_api_key(key_id + crlf)

    with pytest.raises(ContractError, match="control characters"):
        validate_credentials(api_key=key_id, access_token=acc_id + lf)

    with pytest.raises(ContractError, match="control characters"):
        compute_kite_checksum(
            api_key=key_id,
            token=acc_id + cr,
            api_secret=sec_id,
        )

    assert not verify_postback_checksum(
        {
            "order_id": "220303000308932" + lf,
            "order_timestamp": "2026-12-10 09:24:25",
            "checksum": "0" * 64,
        },
        api_secret=sec_id,
    )

    kw = {"public_key": key_id, "kite_access_token": acc_id}
    extracted = extract_zerodha_credentials(kw)
    assert kw == {}
    assert has_usable_kite_session(extracted) is True
    std_binding = CredentialBinding(
        venue="ZERODHA",
        api_key=key_id,
        api_secret=sec_id,
        extra_secrets=dict(extracted.extra_secrets),
    )
    hdrs = build_kite_headers(std_binding)
    assert hdrs["X-Kite-Version"] == "3"
    assert key_id in hdrs["Authorization"]
    assert acc_id in hdrs["Authorization"]
