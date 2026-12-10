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


# ── BHS-05: WebSocket Frame Size Cap, A->B->A Dedup Preservation & Reconnect Mode SSoT ──
def test_bhs05_ws_frame_size_cap_aba_dedup_preservation_and_reconnect_mode_ssot() -> None:
    import json

    from bt_api_zerodha.symbol_codec import InstrumentTokenRegistry
    from bt_api_zerodha.websocket import (
        build_kite_ws_binary_frame,
        build_kite_ws_single_packet,
        decode_kite_ws_binary_frame,
    )

    reg = InstrumentTokenRegistry()
    reg.register("NSE:INFY", 408065)

    stream = ZerodhaMarketStream(
        token_registry=reg,
        max_frame_bytes=512,
        session_generation=1,
    )
    stream.start()

    # 1. Pre-decode oversized binary & text frame rejection + trailing-byte rejection
    with pytest.raises(ContractError, match="max_frame_bytes"):
        stream.handle_raw_frame("x" * 600)

    with pytest.raises(ContractError, match="max_frame_bytes"):
        stream.handle_raw_frame(b"\x00" * 600)

    pkt_a = build_kite_ws_single_packet(
        mode="ltp",
        instrument_token=408065,
        ltp_scaled=154850,
    )
    valid_frame_a = build_kite_ws_binary_frame([pkt_a])
    with pytest.raises(ContractError, match="trailing"):
        decode_kite_ws_binary_frame(valid_frame_a + b"\x99\x99")

    # 2. A -> B -> A oscillation MUST emit 3 distinct dedup_keys (never collapse second A!)
    pkt_b = build_kite_ws_single_packet(
        mode="ltp",
        instrument_token=408065,
        ltp_scaled=154900,
    )
    e1 = stream.handle_raw_frame(valid_frame_a)
    e2 = stream.handle_raw_frame(build_kite_ws_binary_frame([pkt_b]))
    e3 = stream.handle_raw_frame(valid_frame_a)
    assert len(e1) == 1 and len(e2) == 1 and len(e3) == 1
    assert len({e1[0].dedup_key, e2[0].dedup_key, e3[0].dedup_key}) == 3

    # Order postback: exact duplicate retransmit suppressed, A -> B -> A price amend preserved!
    ord_a = json.dumps(
        {
            "type": "order",
            "data": {
                "order_id": "220303000308932",
                "exchange": "NSE",
                "tradingsymbol": "INFY",
                "transaction_type": "BUY",
                "order_type": "LIMIT",
                "status": "OPEN",
                "quantity": 10,
                "filled_quantity": 0,
                "price": 1540.0,
            },
        }
    )
    ord_b = json.dumps(
        {
            "type": "order",
            "data": {
                "order_id": "220303000308932",
                "exchange": "NSE",
                "tradingsymbol": "INFY",
                "transaction_type": "BUY",
                "order_type": "LIMIT",
                "status": "OPEN",
                "quantity": 10,
                "filled_quantity": 0,
                "price": 1541.0,
            },
        }
    )
    oe1 = stream.handle_raw_frame(ord_a)
    oe_dup = stream.handle_raw_frame(ord_a)
    oe2 = stream.handle_raw_frame(ord_b)
    oe3 = stream.handle_raw_frame(ord_a)
    assert len(oe1) == 1
    assert oe_dup == ()
    assert len(oe2) == 1
    assert len(oe3) == 1
    assert len({oe1[0].dedup_key, oe2[0].dedup_key, oe3[0].dedup_key}) == 3

    # 3. Upgrading mode ltp -> full updates reconnect SSoT without stale ltp downgrade
    stream.subscribe(["ltp:NSE:INFY"])
    stream.subscribe(["full:NSE:INFY"])
    recon_frames = [json.loads(f) for f in stream.reconnect_subscription_frames()]
    assert recon_frames == [
        {"a": "subscribe", "v": [408065]},
        {"a": "mode", "v": ["full", [408065]]},
    ]

    # Unsubscribing with different mode alias removes token completely
    stream.unsubscribe(["NSE:INFY"])
    assert stream.subscription_count == 0
    assert stream.reconnect_subscription_frames() == ()

    # 4. Session generation synchronization
    stream.set_session_generation(4)
    assert stream.session_generation == 4
    e4 = stream.handle_raw_frame(valid_frame_a)
    assert e4[0].session_generation == 4


# ── BHS-06: Lazy AsyncHttpEngine, Context Managers, Timeout/Retry & Gzip CSV DoS Cap ──
def test_bhs06_lazy_async_engine_context_managers_timeout_retry_and_gzip_csv_cap() -> None:
    import gzip

    import httpx
    from bt_api_base.exceptions import RequestFailedError
    from bt_api_base.rate_limiter import RateLimiter

    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.instrument_rules import parse_kite_instruments_csv

    key_id, sec_id, acc_id = _ephemeral_creds()

    # 1. Invalid timeout_sec / max_read_retries rejected
    for bad_timeout in (0, -1.5, True, float("nan"), float("inf")):
        with pytest.raises(ContractError, match="timeout_sec"):
            ZerodhaRequestDataStock(
                environment="paper",
                api_key=key_id,
                api_secret=sec_id,
                access_token=acc_id,
                timeout_sec=bad_timeout,
            )

    for bad_retries in (-1, 11, True, 1.5):
        with pytest.raises(ContractError, match="max_read_retries"):
            ZerodhaRequestDataStock(
                environment="paper",
                api_key=key_id,
                api_secret=sec_id,
                access_token=acc_id,
                max_read_retries=bad_retries,
            )

    # 2. Sync context manager + lazy AsyncHttpEngine (zero unawaited async pool on sync-only feed)
    def _csv_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/instruments/ERR":
            return httpx.Response(
                200,
                json={"status": "error", "error_type": "TokenException", "message": "Expired"},
            )
        csv_body = (
            "instrument_token,tradingsymbol,tick_size,lot_size,exchange\n408065,INFY,0.05,1,NSE\n"
        )
        return httpx.Response(200, content=gzip.compress(csv_body.encode("utf-8")))

    with ZerodhaRequestDataStock(
        environment="paper",
        api_key=key_id,
        api_secret=sec_id,
        access_token=acc_id,
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_csv_handler),
    ) as feed:
        assert feed.has_async_http_engine is False
        rows = feed.fetch_csv_endpoint("/instruments/NSE")
        assert len(rows) == 1
        assert rows[0]["tradingsymbol"] == "INFY"
        assert feed.token_registry.get_token("NSE:INFY") == 408065

        with pytest.raises(RequestFailedError):
            feed.fetch_csv_endpoint("/instruments/ERR")
        assert feed.has_async_http_engine is False

    assert feed.is_closed is True

    # 3. Streaming gzip decompression cap prevents zip-bomb OOM
    bomb_payload = gzip.compress(("A" * 2048).encode("utf-8"))
    with pytest.raises(ContractError, match="max_decompressed_bytes"):
        parse_kite_instruments_csv(bomb_payload, max_decompressed_bytes=512)


# ── BHS-07: Local Paper Failed-Amend Lock Preservation, SELL/MARKET Guards & Live MTM ──
def test_bhs07_paper_failed_amend_preserves_lock_sell_market_checks_and_mtm_pnl() -> None:
    from dataclasses import dataclass, field
    from datetime import UTC, datetime
    from decimal import Decimal

    from bt_api_base.contracts.models import (
        AmendOrderRequest,
        CancelOrderRequest,
        OrderLifecycleStatus,
        OrderRequest,
        OrderSide,
        OrderType,
        TickerSnapshot,
    )
    from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus

    from bt_api_zerodha.live_route_driver import ZerodhaLiveRouteDriver
    from bt_api_zerodha.manifest import build_manifest

    @dataclass
    class _Cfg:
        account_id: str = "AB1234"
        environment: str = "paper"
        write_enabled: bool = True
        options: dict[str, str] = field(default_factory=lambda: {"initial_equity_inr": "20000"})

    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]

    def _grant(
        drv: ZerodhaLiveRouteDriver, idx: int, coid: str | None = None
    ) -> WriteAdmissionGrant:
        nid = drv.reserve_native_identity(account_id="AB1234", client_order_id=coid)
        return WriteAdmissionGrant(
            intent_id=f"bhs07-{idx}",
            route="ZERODHA___STK",
            session_generation=drv.current_session_generation(),
            native_identity=nid,
        )

    with ZerodhaLiveRouteDriver(manifest=manifest, descriptor=desc, route_config=_Cfg()) as drv:
        drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:INFY",
                last_price=Decimal("1500.00"),
                bid_price=Decimal("1499.95"),
                ask_price=Decimal("1500.00"),
                observed_at_utc=datetime.now(UTC),
            )
        )

        # 1. Place resting BUY LIMIT 10 @ 1400 -> locks 14,000, free = 6,000
        p1 = drv.send_single_write(
            _grant(drv, 1, "P7-001"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1400.00"),
                client_order_id="P7-001",
            ),
        )
        assert p1.status == WriteStatus.SENT
        assert drv.fetch_balances("AB1234")[0].locked == Decimal("14000.00")
        assert drv.fetch_balances("AB1234")[0].available == Decimal("6000.00")

        # 2. Duplicate client_order_id rejected
        p_dup = drv.send_single_write(
            _grant(drv, 2, "P7-001"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("1"),
                quantity_unit="shares",
                price=Decimal("1400.00"),
                client_order_id="P7-001",
            ),
        )
        assert p_dup.status == WriteStatus.DEFINITE_REJECT
        assert p_dup.error_code == "DUPLICATE_CLIENT_ORDER_ID"

        # 3. Failed amend (qty=20 @ 1400 requires 28,000 > 20,000) MUST preserve 14,000 lock!
        am_fail = drv.send_single_write(
            _grant(drv, 3),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                client_order_id="P7-001",
                new_quantity=Decimal("20"),
                quantity_unit="shares",
            ),
        )
        assert am_fail.status == WriteStatus.DEFINITE_REJECT
        assert am_fail.error_code == "MarginException"
        assert drv.fetch_balances("AB1234")[0].locked == Decimal("14000.00")
        assert drv.fetch_balances("AB1234")[0].available == Decimal("6000.00")

        # 4. Symbol mismatch on amend/cancel rejected
        am_sym = drv.send_single_write(
            _grant(drv, 4),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:TCS",
                client_order_id="P7-001",
                new_price=Decimal("1405.00"),
            ),
        )
        assert am_sym.status == WriteStatus.DEFINITE_REJECT
        assert am_sym.error_code == "ORDER_SYMBOL_MISMATCH"

        can_sym = drv.send_single_write(
            _grant(drv, 5),
            "cancel_order",
            CancelOrderRequest(symbol="NSE:TCS", client_order_id="P7-001"),
        )
        assert can_sym.status == WriteStatus.DEFINITE_REJECT
        assert can_sym.error_code == "ORDER_SYMBOL_MISMATCH"

        # 5. Unbacked CNC SELL rejected with HoldingException; oversized MARKET BUY rejected
        cnc_sell = drv.send_single_write(
            _grant(drv, 6, "P7-CNC"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.SELL,
                order_type=OrderType.LIMIT,
                quantity=Decimal("5"),
                quantity_unit="shares",
                price=Decimal("1550.00"),
                client_order_id="P7-CNC",
                venue_extensions={"product": "CNC"},
            ),
        )
        assert cnc_sell.status == WriteStatus.DEFINITE_REJECT
        assert cnc_sell.error_code == "HoldingException"

        mkt_buy_big = drv.send_single_write(
            _grant(drv, 7, "P7-MKT"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.MARKET,
                quantity=Decimal("10"),
                quantity_unit="shares",
                client_order_id="P7-MKT",
            ),
        )
        assert mkt_buy_big.status == WriteStatus.DEFINITE_REJECT
        assert mkt_buy_big.error_code == "MarginException"

        # 6. Crossing amend_order (>= ask 1500.00) immediately fills at 1500.00!
        am_cross = drv.send_single_write(
            _grant(drv, 8),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                client_order_id="P7-001",
                new_price=Decimal("1505.00"),
            ),
        )
        assert am_cross.status == WriteStatus.SENT
        assert am_cross.order is not None
        assert am_cross.order.status == OrderLifecycleStatus.FILLED
        assert am_cross.order.avg_fill_price == Decimal("1500.00")

        # 7. Seed ticker move to 1525.00 -> MTM unrealized_pnl == +250.00, equity == 20250.00!
        drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:INFY",
                last_price=Decimal("1525.00"),
                bid_price=Decimal("1524.95"),
                ask_price=Decimal("1525.05"),
                observed_at_utc=datetime.now(UTC),
            )
        )
        pos = drv.fetch_positions("AB1234")
        assert len(pos) == 1
        assert pos[0].mark_price == Decimal("1525.00")
        assert pos[0].unrealized_pnl == Decimal("250.00")
        summary = drv.get_account_summary("AB1234")
        assert summary.equity == Decimal("20250.00")


# ── BHS-08: DirectWriteProvider Tag Eviction Leak Fix, Close Guard & Duplicate/Symbol Checks ──
def test_bhs08_direct_writer_tag_eviction_bound_duplicate_coid_symbol_mismatch_and_close() -> None:
    from datetime import UTC, datetime
    from decimal import Decimal

    import httpx
    from bt_api_base.contracts.models import (
        AmendOrderRequest,
        OrderLifecycleStatus,
        OrderRequest,
        OrderSide,
        OrderSnapshot,
        OrderType,
    )
    from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus
    from bt_api_base.rate_limiter import RateLimiter

    from bt_api_zerodha.direct_write_provider import ZerodhaDirectWriteProvider
    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock

    key_id, sec_id, acc_id = _ephemeral_creds()
    wire_calls: list[httpx.Request] = []
    seq_oid = 1000

    def _handler(req: httpx.Request) -> httpx.Response:
        nonlocal seq_oid
        wire_calls.append(req)
        seq_oid += 1
        return httpx.Response(200, json={"status": "success", "data": {"order_id": str(seq_oid)}})

    with ZerodhaRequestDataStock(
        environment="paper",
        api_key=key_id,
        api_secret=sec_id,
        access_token=acc_id,
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_handler),
    ) as feed:
        writer = ZerodhaDirectWriteProvider(feed, route="ZERODHA___STK", max_tracked_orders=16)

        def _grant(idx: int, coid: str | None = None) -> WriteAdmissionGrant:
            nid = writer.reserve_native_identity(account_id="AB1234", client_order_id=coid)
            return WriteAdmissionGrant(
                intent_id=f"bhs08-{idx}",
                route="ZERODHA___STK",
                session_generation=writer.current_session_generation(),
                native_identity=nid,
            )

        # 1. Place order + pre-dispatch duplicate client_order_id + amend symbol mismatch (0 wire)
        out1 = writer.send_single_write(
            _grant(1, "DW8-001"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("5"),
                quantity_unit="shares",
                price=Decimal("1500.00"),
                client_order_id="DW8-001",
            ),
        )
        assert out1.status == WriteStatus.SENT
        assert len(wire_calls) == 1

        out_dup = writer.send_single_write(
            _grant(2, "DW8-001"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("5"),
                quantity_unit="shares",
                price=Decimal("1500.00"),
                client_order_id="DW8-001",
            ),
        )
        assert out_dup.status == WriteStatus.DEFINITE_REJECT
        assert out_dup.error_code == "DUPLICATE_CLIENT_ORDER_ID"
        assert len(wire_calls) == 1

        out_sym_mm = writer.send_single_write(
            _grant(3),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:TCS",
                client_order_id="DW8-001",
                new_price=Decimal("1505.00"),
            ),
        )
        assert out_sym_mm.status == WriteStatus.DEFINITE_REJECT
        assert out_sym_mm.error_code == "ORDER_SYMBOL_MISMATCH"
        assert len(wire_calls) == 1

        # 2. Record > max_tracked_orders terminal orders -> _order_id_by_tag stays strictly bounded!
        for i in range(40):
            oid_i = f"OID-{i:04d}"
            coid_i = f"COID-{i:04d}"
            tag_i = f"TAG{i:04d}"
            snap_i = OrderSnapshot(
                route="ZERODHA___STK",
                account_id="AB1234",
                symbol="NSE:INFY",
                order_id=oid_i,
                client_order_id=coid_i,
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                status=OrderLifecycleStatus.FILLED,
                quantity=Decimal("1"),
                filled_quantity=Decimal("1"),
                quantity_unit="shares",
                price=Decimal("1500.00"),
                updated_at_utc=datetime.now(UTC),
                venue_extensions={"tag": tag_i},
            )
            writer._record_tracked_order(
                oid_str=oid_i,
                coid_str=coid_i,
                tag_str=tag_i,
                snap=snap_i,
                strategy_id="S1",
            )
        assert len(writer._coid_by_order_id) <= 16
        assert len(writer._order_id_by_tag) <= 16
        assert len(writer._tag_by_order_id) <= 16

        # 3. close() blocks further reserve_native_identity & send_single_write
        pre_close_grant = _grant(99, "DW8-099")
        writer.close()
        assert writer.is_closed is True
        with pytest.raises(ContractError, match="already closed"):
            writer.reserve_native_identity(account_id="AB1234")
        with pytest.raises(ContractError, match="already closed"):
            writer.send_single_write(
                pre_close_grant,
                "place_order",
                OrderRequest(
                    symbol="NSE:INFY",
                    side=OrderSide.BUY,
                    order_type=OrderType.LIMIT,
                    quantity=Decimal("1"),
                    quantity_unit="shares",
                    price=Decimal("1500.00"),
                ),
            )


# ── BHS-09: Typed Ports Personal-Plan Latching, Strict Profile Checks & PEP 562 Lazy Init ──
def test_bhs09_typed_ports_personal_plan_denial_strict_profile_and_lazy_package_init() -> None:
    import os
    import subprocess
    import sys
    from pathlib import Path

    import httpx
    from bt_api_base.rate_limiter import RateLimiter

    import bt_api_zerodha
    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.typed_ports import (
        create_zerodha_account_session_port,
        create_zerodha_identity_assurance_port,
        create_zerodha_market_session_port,
    )

    key_id, sec_id, acc_id = _ephemeral_creds()
    profile_payload: dict[str, object] = {
        "status": "success",
        "data": {"user_id": "AB1234", "broker": "OTHER_BROKER"},
    }
    quote_allowed = False

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/user/profile":
            return httpx.Response(200, json=profile_payload)
        if req.url.path == "/quote/ltp":
            if not quote_allowed:
                return httpx.Response(
                    403,
                    json={
                        "status": "error",
                        "error_type": "PermissionException",
                        "message": "Insufficient permission for Personal plan",
                    },
                )
            return httpx.Response(
                200,
                json={"status": "success", "data": {"NSE:INFY": {"last_price": 1548.5}}},
            )
        return httpx.Response(200, json={"status": "success", "data": {}})

    with ZerodhaRequestDataStock(
        environment="paper",
        api_key=key_id,
        api_secret=sec_id,
        access_token=acc_id,
        user_id="AB1234",
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_handler),
    ) as feed:
        acct_port = create_zerodha_account_session_port(feed)
        id_port = create_zerodha_identity_assurance_port(
            feed, account_id="AB1234", expected_user_id="AB1234"
        )
        mkt_port = create_zerodha_market_session_port(feed)

        # Wrong broker ('OTHER_BROKER') or missing broker MUST fail closed!
        assert acct_port.verify_once() is False
        assert id_port.verify_account_identity("AB1234", "paper") is False

        profile_payload = {"status": "success", "data": {"user_id": "AB1234"}}
        assert acct_port.verify_once() is False
        assert id_port.verify_account_identity("AB1234", "paper") is False

        profile_payload = {
            "status": "success",
            "data": {"user_id": "AB1234", "broker": "ZERODHA"},
        }
        assert acct_port.verify_once() is True
        assert id_port.verify_account_identity("AB1234", "paper") is True

        # Personal plan PermissionException latches is_market_ready() -> False
        assert mkt_port.verify_paid_market_data_access() is False
        assert mkt_port.is_market_ready() is False

        # Re-probing when paid plan is enabled restores readiness
        quote_allowed = True
        assert mkt_port.verify_paid_market_data_access() is True
        assert mkt_port.is_market_ready() is True

    # Verify PEP 562 lazy import: fresh interpreter importing bt_api_zerodha does NOT load feeds!
    repo_root = Path(__file__).resolve().parent.parent
    sub_env = dict(os.environ)
    sub_env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + sub_env.get("PYTHONPATH", "")
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import sys, bt_api_zerodha; "
                "assert 'bt_api_zerodha.feeds.stock' not in sys.modules; "
                "assert 'bt_api_zerodha.live_route_driver' not in sys.modules; "
                "assert callable(bt_api_zerodha.build_manifest)"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
        env=sub_env,
    )
    assert proc.returncode == 0
    assert set(bt_api_zerodha.__all__).issubset(set(dir(bt_api_zerodha)))


# ── BHS-10: CI/Release Supply-Chain Workflow Hardening & Root MIT LICENSE ──
def test_bhs10_ci_and_release_workflow_hardening_and_mit_license() -> None:
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    ci_text = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    rel_text = (repo_root / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
    license_text = (repo_root / "LICENSE").read_text(encoding="utf-8")

    # 1. CI workflow aligns with bt_api_base 1.x, src/ layout, strict mypy, and least privilege
    assert "bt_api_base>=0.15,<1.0" not in ci_text
    assert "bt_api_base>=1.0.0,<2.0.0" in ci_text
    assert "ruff check bt_api_zerodha" not in ci_text
    assert "ruff format --check src tests" in ci_text
    assert "ruff check src tests" in ci_text
    assert "mypy --config-file pyproject.toml src/bt_api_zerodha tests" in ci_text
    assert "persist-credentials: false" in ci_text
    assert "contents: read" in ci_text
    assert '"3.12"' in ci_text and '"3.13"' in ci_text

    # 2. Release workflow isolates build from write/OIDC jobs and drops static PyPI API password
    assert "PYPI_API_TOKEN" not in rel_text
    assert "persist-credentials: false" in rel_text
    assert "twine check --strict dist/*" in rel_text
    assert "actions/upload-artifact@v4" in rel_text
    assert "actions/download-artifact@v4" in rel_text
    assert "id-token: write" in rel_text

    # 3. Root MIT LICENSE matches pyproject.toml
    assert "MIT License" in license_text
    assert "cloudQuant" in license_text
