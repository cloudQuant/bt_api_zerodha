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


# ── BHS-02: Eliminate Silent Live BUY Fallback, Strict Int/Bool & Order Invariants ──
def test_bhs02_make_order_requires_explicit_direction_and_rejects_typos_and_fractions() -> None:
    from decimal import Decimal
    from urllib.parse import parse_qs

    import httpx

    from bt_api_zerodha.normalization import parse_strict_bool, parse_strict_int
    from tests.conftest import build_mock_feed

    wire_requests: list[httpx.Request] = []
    feed = build_mock_feed(environment="paper", on_request=wire_requests.append)
    try:
        with pytest.raises(ContractError, match="explicit direction"):
            feed.make_order("NSE:INFY", 10, price=1500, order_type="limit")

        with pytest.raises(ContractError, match="explicit direction"):
            feed.make_order("NSE:INFY", 10, price=1500, order_type="sel-limit")

        with pytest.raises(ContractError, match="Ambiguous offset"):
            feed.make_order("NSE:INFY", 10, price=1500, order_type="limit", offset="close")

        with pytest.raises(ContractError, match="Conflicting"):
            feed.make_order("NSE:INFY", 10, price=1500, order_type="sell-limit", side="BUY")

        with pytest.raises(ContractError, match="fractional"):
            feed.make_order("NSE:INFY", 2.9, price=1500, order_type="buy-limit")

        with pytest.raises(ContractError, match="bool"):
            feed.place_order(
                symbol="NSE:INFY",
                side="BUY",
                quantity=True,
                order_type="MARKET",
            )

        with pytest.raises(ContractError, match="requires positive price"):
            feed.place_order(symbol="NSE:INFY", side="BUY", quantity=10, order_type="LIMIT")

        with pytest.raises(ContractError, match="requires positive trigger_price"):
            feed.place_order(
                symbol="NSE:INFY",
                side="BUY",
                quantity=10,
                order_type="SL",
                price=Decimal("1500"),
            )

        with pytest.raises(ContractError, match="disclosed_quantity"):
            feed.place_order(
                symbol="NSE:INFY",
                side="BUY",
                quantity=10,
                order_type="MARKET",
                disclosed_quantity=11,
            )

        with pytest.raises(ContractError, match="iceberg"):
            feed.place_order(
                symbol="NSE:INFY",
                side="BUY",
                quantity=10,
                order_type="LIMIT",
                variety="iceberg",
                price=Decimal("1500"),
            )

        assert len(wire_requests) == 0
        assert parse_strict_bool("false", field_name="autoslice") is False
        assert parse_strict_bool("true", field_name="autoslice") is True
        assert parse_strict_int("10", field_name="quantity", min_value=1) == 10

        feed.make_order(
            "NSE:INFY",
            10,
            price="1500.50",
            order_type="sell-limit",
            autoslice="false",
        )
        assert len(wire_requests) == 1
        parsed_form = parse_qs(wire_requests[0].content.decode("utf-8"))
        assert parsed_form["transaction_type"] == ["SELL"]
        assert parsed_form["quantity"] == ["10"]
        assert parsed_form["autoslice"] == ["false"]
    finally:
        feed.disconnect()


def test_bhs02_direct_write_provider_pre_dispatch_order_invariants_and_strict_autoslice() -> None:
    from decimal import Decimal
    from urllib.parse import parse_qs

    import httpx
    from bt_api_base.contracts.models import OrderRequest, OrderSide, OrderType
    from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus

    from bt_api_zerodha.direct_write_provider import ZerodhaDirectWriteProvider
    from tests.conftest import build_mock_feed

    wire_requests: list[httpx.Request] = []
    feed = build_mock_feed(environment="paper", on_request=wire_requests.append)
    writer = ZerodhaDirectWriteProvider(feed, route="ZERODHA___STK")
    try:

        def _grant(idx: int) -> WriteAdmissionGrant:
            nid = writer.reserve_native_identity(account_id="AB1234", client_order_id=f"coid{idx}")
            return WriteAdmissionGrant(
                intent_id=f"intent-{idx}",
                route="ZERODHA___STK",
                session_generation=writer.current_session_generation(),
                native_identity=nid,
            )

        out_no_trig = writer.send_single_write(
            _grant(1),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.STOP_LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1500"),
                stop_price=None,
            ),
        )
        assert out_no_trig.status == WriteStatus.DEFINITE_REJECT
        assert len(wire_requests) == 0

        out_raw_no_px = writer.send_single_write(
            _grant(10),
            "raw:place_order",
            {
                "symbol": "NSE:INFY",
                "side": "BUY",
                "quantity": 10,
                "order_type": "LIMIT",
                "price": None,
            },
        )
        assert out_raw_no_px.status == WriteStatus.DEFINITE_REJECT
        assert len(wire_requests) == 0

        out_bad_iceberg = writer.send_single_write(
            _grant(2),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1500"),
                venue_extensions={"variety": "iceberg", "iceberg_legs": 3},
            ),
        )
        assert out_bad_iceberg.status == WriteStatus.DEFINITE_REJECT
        assert len(wire_requests) == 0

        out_ok = writer.send_single_write(
            _grant(3),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.SELL,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1500"),
                venue_extensions={"autoslice": "false"},
            ),
        )
        assert out_ok.status == WriteStatus.SENT
        assert len(wire_requests) == 1
        parsed_form = parse_qs(wire_requests[0].content.decode("utf-8"))
        assert parsed_form["autoslice"] == ["false"]
    finally:
        feed.disconnect()


# ── BHS-03: Error Context Redaction, 5xx Ambiguity Precedence & raw_decode ──
def test_bhs03_recursive_error_redaction_and_5xx_ambiguity_precedence() -> None:
    import json

    from bt_api_base.error import ErrorCategory, UnifiedErrorCode
    from bt_api_base.exceptions import RequestFailedError

    from bt_api_zerodha.errors import (
        ZerodhaErrorTranslator,
        classify_zerodha_error,
        extract_zerodha_error_from_exception,
        redact_zerodha_structure,
    )

    key_id, sec_id, acc_id = _ephemeral_creds()
    raw_err = {
        "status": "error",
        "error_type": "TokenException",
        "message": f"Invalid access_token={acc_id} for api_key={key_id}",
        "access_token": acc_id,
        "nested": {"api_secret": sec_id, "items": [{"checksum": sec_id}]},
    }
    scrubbed_map = redact_zerodha_structure(raw_err)
    assert scrubbed_map["access_token"] == "***REDACTED***"
    assert scrubbed_map["nested"]["api_secret"] == "***REDACTED***"
    assert scrubbed_map["nested"]["items"][0]["checksum"] == "***REDACTED***"

    unified = ZerodhaErrorTranslator.translate(raw_err)
    assert unified is not None
    assert acc_id not in unified.message
    assert key_id not in unified.message
    assert acc_id not in (unified.original_error or "")
    dumped_ctx = json.dumps(unified.context)
    assert acc_id not in dumped_ctx
    assert sec_id not in dumped_ctx
    assert key_id not in dumped_ctx
    assert "***" in dumped_ctx

    # HTTP 502 mentioning access_token upstream MUST remain SYSTEM / EXECUTION_UNKNOWN
    gw_502 = {
        "status": "error",
        "message": "Upstream access_token validation gateway timed out",
        "http_status": 502,
    }
    u_502 = ZerodhaErrorTranslator.translate(gw_502)
    assert u_502 is not None
    assert u_502.code == UnifiedErrorCode.EXCHANGE_MAINTENANCE
    assert u_502.category == ErrorCategory.SYSTEM

    c_502 = classify_zerodha_error(gw_502)
    assert c_502 is not None
    assert c_502.execution_unknown is True
    assert c_502.definite_reject is False
    assert c_502.is_auth_error is False
    assert c_502.is_permission_error is False

    # InputException batch limit must map to INVALID_PARAMETER, not INVALID_SYMBOL
    batch_err = {
        "status": "error",
        "error_type": "InputException",
        "message": "Maximum 500 instruments allowed in a single quote request.",
    }
    u_batch = ZerodhaErrorTranslator.translate(batch_err)
    assert u_batch is not None
    assert u_batch.code == UnifiedErrorCode.INVALID_PARAMETER

    sym_err = {
        "status": "error",
        "error_type": "InputException",
        "message": "Invalid tradingsymbol BOGUS123",
    }
    u_sym = ZerodhaErrorTranslator.translate(sym_err)
    assert u_sym is not None
    assert u_sym.code == UnifiedErrorCode.INVALID_SYMBOL

    # Trailing suffix after JSON object + `(HTTP 502)` in message text must parse via raw_decode
    trailing_exc = RequestFailedError(
        'Kite failure (HTTP 502): {"status":"error","message":"Upstream gateway reset"} '
        "[post-wire diagnostic]"
    )
    extracted = extract_zerodha_error_from_exception(trailing_exc)
    assert extracted is not None
    assert extracted.execution_unknown is True
    assert extracted.definite_reject is False
    assert extracted.is_auth_error is False


# ── BHS-04: Quote/OrderBook Cross-Symbol Isolation, Ack Status & Freeze/Deepcopy Safety ──
def test_bhs04_cross_symbol_isolation_cancel_modify_ack_and_frozen_containers() -> None:
    import copy
    from decimal import Decimal

    from bt_api_base.containers.orders.order import OrderStatus

    from bt_api_zerodha.containers import (
        ZerodhaAccountData,
        ZerodhaBalanceData,
        ZerodhaBarData,
        ZerodhaOrderBookData,
        ZerodhaOrderData,
        ZerodhaPositionData,
        ZerodhaSymbolData,
        ZerodhaTickerData,
        ZerodhaTradeData,
    )
    from tests.conftest import build_mock_feed

    # 1. Requesting NSE:INFY against a payload containing ONLY NSE:TCS MUST NOT contaminate!
    other_quote = {
        "status": "success",
        "data": {
            "NSE:TCS": {
                "instrument_token": 2953217,
                "last_price": 3890.25,
                "depth": {
                    "buy": [{"price": 3890.0, "quantity": 25, "orders": 2}],
                    "sell": [{"price": 3890.5, "quantity": 30, "orders": 3}],
                },
            }
        },
    }
    infy_tk = ZerodhaTickerData(other_quote, "NSE:INFY", "STK", True).init_data()
    assert infy_tk.get_last_price() is None
    assert infy_tk.extract_decimals_inr()["last_price"] is None

    infy_ob = ZerodhaOrderBookData(other_quote, "NSE:INFY", "STK", True).init_data()
    assert infy_ob.get_bid_price_list() == []
    assert infy_ob.get_ask_price_list() == []
    assert infy_ob.extract_decimal_levels() == ((), ())

    # 2. cancel_order -> CANCELED and modify_order -> ACCEPTED (not SUBMITTED!)
    feed = build_mock_feed(environment="paper")
    try:
        cancel_resp = feed.cancel_order("NSE:INFY", "220303000308932")
        cancel_orders = cancel_resp.get_data()
        assert len(cancel_orders) == 1
        assert cancel_orders[0].get_order_status() == OrderStatus.CANCELED

        mod_resp = feed.modify_order(order_id="220303000308932", price=Decimal("1541.50"))
        mod_orders = mod_resp.get_data()
        assert len(mod_orders) == 1
        assert mod_orders[0].get_order_status() == OrderStatus.ACCEPTED
    finally:
        feed.disconnect()

    # 3. Demat holding with 0 quantity -> position_side == "NET"
    zero_holding = {
        "isin": "INE009A01021",
        "tradingsymbol": "INFY",
        "exchange": "NSE",
        "quantity": 0,
        "t1_quantity": 0,
        "average_price": 0.0,
        "last_price": 1548.5,
        "pnl": 0.0,
    }
    pos_zero = ZerodhaPositionData(zero_holding, "NSE:INFY", "STK", True).init_data()
    assert pos_zero.get_position_side() == "NET"

    # 4. All 9 containers: freeze() BEFORE get_all_data()/str()/deepcopy()/list getters
    tcs_quote = copy.deepcopy(other_quote)
    containers = [
        ZerodhaAccountData({"data": {"equity": {"net": 1000.0}}}, "INR", "STK", True),
        ZerodhaBalanceData({"data": {"equity": {"net": 1000.0}}}, "INR", "STK", True),
        ZerodhaBarData(
            [["2025-01-17T09:15:00+0530", 100, 105, 99, 102, 500]], "NSE:INFY", "STK", True
        ),
        ZerodhaOrderBookData(tcs_quote, "NSE:TCS", "STK", True),
        ZerodhaOrderData({"data": {"order_id": "101"}}, "NSE:TCS", "STK", True),
        ZerodhaPositionData(zero_holding, "NSE:INFY", "STK", True),
        ZerodhaSymbolData({"exchange": "NSE", "tradingsymbol": "TCS", "tick_size": 0.05}, True),
        ZerodhaTickerData(tcs_quote, "NSE:TCS", "STK", True),
        ZerodhaTradeData(
            {"trade_id": "901", "order_id": "101", "quantity": 5, "average_price": 100.0},
            "NSE:TCS",
            "STK",
            True,
        ),
    ]
    for item in containers:
        item.freeze()
        assert item.is_frozen() is True
        all_d = item.get_all_data()
        assert isinstance(all_d, dict)
        assert len(str(item)) > 0
        cloned = copy.deepcopy(item)
        assert cloned.is_frozen() is True
        assert cloned.get_all_data() == all_d

    frozen_ob = containers[3]
    assert isinstance(frozen_ob, ZerodhaOrderBookData)
    assert isinstance(frozen_ob.get_bid_price_list(), list)
    assert isinstance(frozen_ob.get_ask_price_list(), list)
    assert isinstance(frozen_ob.get_bid_volume_list(), list)
    assert isinstance(frozen_ob.get_ask_volume_list(), list)
    assert isinstance(frozen_ob.get_bid_trade_nums(), list)
    assert isinstance(frozen_ob.get_ask_trade_nums(), list)
    assert len(frozen_ob.extract_decimal_levels()[0]) == 1

    frozen_tk = containers[7]
    assert isinstance(frozen_tk, ZerodhaTickerData)
    assert frozen_tk.extract_decimals_inr()["last_price"] == Decimal("3890.25")
