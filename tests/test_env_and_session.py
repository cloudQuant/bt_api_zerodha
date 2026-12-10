"""Tests for Kite Connect v3 environment isolation, OAuth checksums, token rules & fake guard."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime

import pytest
from bt_api_base.adapter.security import CredentialBinding
from bt_api_base.contracts.errors import AmbiguousInstrumentError, ContractError

from bt_api_zerodha.auth import (
    build_kite_headers,
    build_kite_login_url,
    build_kite_ws_url,
    build_session_token_form,
    compute_kite_checksum,
    compute_postback_checksum,
    extract_request_token_from_redirect,
    is_token_expired_by_ist_flush,
    resolve_base_url,
    validate_credentials,
    verify_postback_checksum,
)
from bt_api_zerodha.environment import (
    LIVE_REST_BASE_URL,
    PAPER_MOCK_REST_BASE_URL,
    parse_zerodha_environment,
    resolve_endpoint_profile,
    validate_environment_url,
)
from bt_api_zerodha.errors import redact_zerodha_sensitive_data
from bt_api_zerodha.fake_provider import ZerodhaExplicitFakeProvider
from bt_api_zerodha.symbol_codec import ZerodhaSymbolCodec, compute_instrument_token
from tests.conftest import TEST_ACCESS_TOKEN, TEST_API_KEY, TEST_API_SECRET


def test_environment_separation_fixes_legacy_sandbox_equals_live_bug() -> None:
    assert LIVE_REST_BASE_URL == "https://api.kite.trade"
    assert PAPER_MOCK_REST_BASE_URL == "https://mock.kite.local"
    assert resolve_base_url(paper=False) != resolve_base_url(paper=True)

    live_prof = resolve_endpoint_profile("live")
    assert live_prof.rest_base_url == "https://api.kite.trade"
    assert live_prof.ws_url == "wss://ws.kite.trade"
    assert live_prof.login_url == "https://kite.zerodha.com/connect/login"

    paper_prof = resolve_endpoint_profile("paper")
    assert paper_prof.rest_base_url == "https://mock.kite.local"
    assert paper_prof.ws_url == "wss://mock.kite.local"

    for unavailable_env in ("sandbox", "testnet", "uat", "staging"):
        with pytest.raises(ContractError, match="unavailable"):
            parse_zerodha_environment(unavailable_env)

    for live_url in (
        "https://api.kite.trade",
        "wss://ws.kite.trade",
        "https://kite.zerodha.com/connect/login",
    ):
        with pytest.raises(ContractError, match="forbidden"):
            validate_environment_url("paper", live_url)

    with pytest.raises(ContractError, match="Non-TLS"):
        validate_environment_url("live", "http://api.kite.trade")


def test_strict_kite_v3_token_validation_and_headers() -> None:
    with pytest.raises(ContractError, match="api_key"):
        validate_credentials(access_token=TEST_ACCESS_TOKEN)

    with pytest.raises(ContractError, match="access_token"):
        validate_credentials(api_key=TEST_API_KEY, access_token="")

    with pytest.raises(ContractError, match="Invalid access_token"):
        validate_credentials(api_key=TEST_API_KEY, access_token="short")

    bad_tok = TEST_ACCESS_TOKEN + chr(10) + "tail"
    with pytest.raises(ContractError, match="control characters"):
        validate_credentials(api_key=TEST_API_KEY, access_token=bad_tok)

    k1, t1 = validate_credentials(api_key=TEST_API_KEY, access_token=TEST_ACCESS_TOKEN)
    assert (k1, t1) == (TEST_API_KEY, TEST_ACCESS_TOKEN)

    combined = f"token {TEST_API_KEY}:{TEST_ACCESS_TOKEN}"
    k2, t2 = validate_credentials(access_token=combined)
    assert (k2, t2) == (TEST_API_KEY, TEST_ACCESS_TOKEN)

    binding = CredentialBinding(
        venue="ZERODHA",
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        extra_secrets={"access_token": TEST_ACCESS_TOKEN},
    )
    headers = build_kite_headers(binding)
    assert headers["X-Kite-Version"] == "3"
    assert headers["Authorization"] == f"token {TEST_API_KEY}:{TEST_ACCESS_TOKEN}"

    ws_url = build_kite_ws_url("wss://ws.kite.trade", binding)
    assert f"api_key={TEST_API_KEY}" in ws_url
    assert f"access_token={TEST_ACCESS_TOKEN}" in ws_url


def test_oauth_login_redirect_session_checksum_and_postback_verification() -> None:
    login_url = build_kite_login_url(
        TEST_API_KEY,
        redirect_params={"state": "s1", "acct": "AB1234"},
        environment="live",
    )
    assert login_url.startswith("https://kite.zerodha.com/connect/login?")
    assert "v=3" in login_url
    assert f"api_key={TEST_API_KEY}" in login_url

    req_sample = "reqTok1234567890abcd"
    extracted = extract_request_token_from_redirect(
        f"https://mock.kite.local/cb?action=login&status=success&request_token={req_sample}"
    )
    assert extracted["request_token"] == req_sample

    with pytest.raises(ContractError, match="failure status"):
        extract_request_token_from_redirect(
            "https://mock.kite.local/cb?status=error&message=cancelled"
        )

    raw_bytes = f"{TEST_API_KEY}{req_sample}{TEST_API_SECRET}".encode()
    expected_sha = hashlib.sha256(raw_bytes).hexdigest()
    assert (
        compute_kite_checksum(
            api_key=TEST_API_KEY,
            token=req_sample,
            api_secret=TEST_API_SECRET,
        )
        == expected_sha
    )
    form = build_session_token_form(
        api_key=TEST_API_KEY,
        request_token=req_sample,
        api_secret=TEST_API_SECRET,
    )
    assert form["checksum"] == expected_sha

    pb_csum = compute_postback_checksum(
        order_id="220303000308932",
        order_timestamp="2026-12-10 09:24:25",
        api_secret=TEST_API_SECRET,
    )
    assert verify_postback_checksum(
        {
            "order_id": "220303000308932",
            "order_timestamp": "2026-12-10 09:24:25",
            "checksum": pb_csum,
        },
        api_secret=TEST_API_SECRET,
    )
    assert not verify_postback_checksum(
        {
            "order_id": "220303000308932",
            "order_timestamp": "2026-12-10 09:24:25",
            "checksum": "0" * 64,
        },
        api_secret=TEST_API_SECRET,
    )


def test_ist_0600_daily_flush_and_secret_redaction() -> None:
    issued = datetime(2026, 12, 10, 3, 30, 0, tzinfo=UTC)
    assert not is_token_expired_by_ist_flush(
        issued, now_utc=datetime(2026, 12, 10, 10, 0, 0, tzinfo=UTC)
    )
    assert is_token_expired_by_ist_flush(
        issued, now_utc=datetime(2026, 12, 11, 0, 31, 0, tzinfo=UTC)
    )

    binding = CredentialBinding(
        venue="ZERODHA",
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        extra_secrets={"access_token": TEST_ACCESS_TOKEN},
    )
    sample_err = f"failed with {TEST_ACCESS_TOKEN} and {TEST_API_SECRET}"
    redacted = redact_zerodha_sensitive_data(sample_err, binding)
    assert TEST_ACCESS_TOKEN not in redacted
    assert TEST_API_SECRET not in redacted


def test_symbol_codec_and_explicit_fake_provider_isolation() -> None:
    assert compute_instrument_token("NSE", 1594) == 408065
    assert compute_instrument_token("BSE", 500112) == 128028676

    codec = ZerodhaSymbolCodec("STK")
    assert codec.to_canonical_symbol("nse:infy") == "NSE:INFY"
    iid = codec.to_instrument_id("NSE:INFY")
    assert iid.conid == 408065
    assert iid.exchange_code == "NSE"

    with pytest.raises(AmbiguousInstrumentError):
        codec.to_canonical_symbol("INFY")

    with pytest.raises(ContractError, match="forbidden"):
        ZerodhaExplicitFakeProvider(environment="live", paper=False)

    fake = ZerodhaExplicitFakeProvider(environment="paper", paper=True)
    q = fake.get_quote("NSE:INFY")
    assert q["is_fake"] is True
    assert q["simulated"] is True
