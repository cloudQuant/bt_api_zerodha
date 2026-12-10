"""Offline regression suite for Iteration 02 Alibaba Open Code Review (`OCR-01`..`OCR-10`)."""

from __future__ import annotations

import asyncio
from urllib.parse import quote

import httpx
import pytest
from bt_api_base.contracts.errors import ContractError

from bt_api_zerodha.environment import LIVE_REST_BASE_URL
from tests.conftest import build_mock_feed


# ── OCR-01: Relative REST/CSV Path SSRF, Authority-Override & Traversal Guard ──
def test_ocr01_relative_rest_and_csv_path_ssrf_and_traversal_guards() -> None:
    wire_requests: list[httpx.Request] = []
    feed = build_mock_feed(environment="paper", on_request=wire_requests.append)
    try:
        ext_https = LIVE_REST_BASE_URL.replace("api.kite.trade", "untrusted-node.local") + "/p"
        ext_http = ext_https.replace("https:", "http:")
        ext_proto_rel = "//" + "untrusted-node.local/p"
        enc_up = quote(".", safe="") + quote(".", safe="")
        enc_lf = quote(chr(10), safe="")
        malicious_paths = (
            ext_proto_rel,
            ext_https,
            ext_http,
            "/instruments/../admin",
            f"/instruments/{enc_up}/admin",
            "/instruments//double",
            "/instruments\\back",
            "/instruments#frag",
            "/orders/{unformatted}",
            "/instruments" + chr(13) + chr(10),
            f"/instruments?i=NSE:INFY{enc_lf}",
            "   ",
        )
        for bad_path in malicious_paths:
            with pytest.raises(ContractError):
                feed.request(bad_path)
            with pytest.raises(ContractError):
                asyncio.run(feed.async_request(bad_path))
            with pytest.raises(ContractError):
                feed.fetch_csv_endpoint(bad_path)

        assert wire_requests == []

        # Valid relative raw path with existing query parameter appends extra params with '&'
        resp = feed.request("/quote/ltp?v=3", params=[("i", "NSE:INFY")])
        assert resp.get_input_data()["status"] == "success"
        assert len(wire_requests) == 1
        assert wire_requests[0].url.host == "mock.kite.local"
        assert wire_requests[0].url.path == "/quote/ltp"
        assert b"v=3&i=NSE:INFY" in wire_requests[0].url.query
    finally:
        feed.disconnect()


# ── OCR-02: Strict Trigger-Price Parsing/Tick-Check, Amend Bounds & TTL Invariants ──
def test_ocr02_strict_trigger_price_tick_alignment_amend_bounds_and_ttl_invariants() -> None:
    from datetime import UTC, datetime
    from decimal import Decimal

    from bt_api_base.contracts.models import (
        AmendOrderRequest,
        InstrumentId,
        InstrumentSpec,
        OrderLifecycleStatus,
        OrderRequest,
        OrderSide,
        OrderSnapshot,
        OrderType,
    )
    from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus

    from bt_api_zerodha.direct_write_provider import ZerodhaDirectWriteProvider

    wire_requests: list[httpx.Request] = []
    feed = build_mock_feed(environment="paper", on_request=wire_requests.append)
    capped_spec = InstrumentSpec(
        instrument_id=InstrumentId(
            venue="ZERODHA",
            market_type="STK",
            canonical_symbol="NSE:INFY",
            native_symbol="NSE:INFY",
            base_ccy="INFY",
            quote_ccy="INR",
            settle_ccy="INR",
            exchange_code="NSE",
            conid=408065,
        ),
        native_quantity_unit="shares",
        tick_size=Decimal("0.05"),
        lot_size=Decimal("1"),
        min_qty=Decimal("1"),
        max_qty=Decimal("50"),
        contract_multiplier=Decimal("1"),
    )
    writer = ZerodhaDirectWriteProvider(
        feed,
        route="ZERODHA___STK",
        spec_resolver=lambda sym: capped_spec if sym == "NSE:INFY" else None,
    )
    try:

        def _grant(idx: int) -> WriteAdmissionGrant:
            nid = writer.reserve_native_identity(
                account_id="AB1234",
                client_order_id=f"ocr02-{idx}",
            )
            return WriteAdmissionGrant(
                intent_id=f"ocr02-int-{idx}",
                route="ZERODHA___STK",
                session_generation=writer.current_session_generation(),
                native_identity=nid,
            )

        # 1. Invalid/negative/unaligned venue_extensions['trigger_price'] MUST reject (never strip!)
        for idx, bad_trig in enumerate(("not-a-number", "-1500.00", "0", "1540.03", True), start=1):
            out = writer.send_single_write(
                _grant(idx),
                "place_order",
                OrderRequest(
                    symbol="NSE:INFY",
                    side=OrderSide.BUY,
                    order_type=OrderType.LIMIT,
                    quantity=Decimal("10"),
                    quantity_unit="shares",
                    price=Decimal("1540.00"),
                    venue_extensions={"trigger_price": bad_trig},
                ),
            )
            assert out.status == WriteStatus.DEFINITE_REJECT
            assert out.error_code == "InputException"

        # 2. Seed a partially-filled tracked order (qty=10, filled=6)
        partial_snap = OrderSnapshot(
            route="ZERODHA___STK",
            account_id="AB1234",
            symbol="NSE:INFY",
            order_id="220303000308932",
            client_order_id="OCR02-PARTIAL",
            side=OrderSide.BUY,
            order_type=OrderType.LIMIT,
            status=OrderLifecycleStatus.PARTIALLY_FILLED,
            quantity=Decimal("10"),
            filled_quantity=Decimal("6"),
            quantity_unit="shares",
            price=Decimal("1540.00"),
            updated_at_utc=datetime.now(UTC),
            venue_extensions={"variety": "regular"},
        )
        writer._record_tracked_order(
            oid_str="220303000308932",
            coid_str="OCR02-PARTIAL",
            tag_str="OCR02-PARTIAL",
            snap=partial_snap,
            strategy_id="S1",
        )

        # Amending new_quantity <= filled_quantity (6) MUST reject pre-dispatch
        out_le_filled = writer.send_single_write(
            _grant(20),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id="220303000308932",
                new_quantity=Decimal("6"),
                quantity_unit="shares",
            ),
        )
        assert out_le_filled.status == WriteStatus.DEFINITE_REJECT

        # Amending new_quantity > spec.max_qty (50) MUST reject pre-dispatch
        out_gt_max = writer.send_single_write(
            _grant(21),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id="220303000308932",
                new_quantity=Decimal("55"),
                quantity_unit="shares",
            ),
        )
        assert out_gt_max.status == WriteStatus.DEFINITE_REJECT

        # Amending new_disclosed_quantity > prior.quantity (10) when new_quantity omitted -> reject
        out_disc = writer.send_single_write(
            _grant(22),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id="220303000308932",
                new_price=Decimal("1541.00"),
                venue_extensions={"new_disclosed_quantity": 25},
            ),
        )
        assert out_disc.status == WriteStatus.DEFINITE_REJECT

        # Unaligned new_trigger_price ('1541.03') -> reject
        out_bad_new_trig = writer.send_single_write(
            _grant(23),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id="220303000308932",
                new_price=Decimal("1541.00"),
                venue_extensions={"new_trigger_price": "1541.03"},
            ),
        )
        assert out_bad_new_trig.status == WriteStatus.DEFINITE_REJECT

        # validity='TTL' without validity_ttl rejected in DirectWriteProvider & modify_order
        out_ttl = writer.send_single_write(
            _grant(24),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id="220303000308932",
                new_price=Decimal("1541.00"),
                venue_extensions={"validity": "TTL"},
            ),
        )
        assert out_ttl.status == WriteStatus.DEFINITE_REJECT
        with pytest.raises(ContractError, match="validity_ttl"):
            feed.modify_order(order_id="220303000308932", validity="TTL")

        # confirm_order_history="false" string must NOT fire an extra GET /orders/{id} call
        assert wire_requests == []
        out_ok = writer.send_single_write(
            _grant(25),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                venue_extensions={"confirm_order_history": "false"},
            ),
        )
        assert out_ok.status == WriteStatus.SENT
        assert len(wire_requests) == 1
        assert wire_requests[0].method == "POST"
    finally:
        feed.disconnect()


# ── OCR-03: Shared-Tag client_order_id Isolation, Account Ownership & Long-Tag Reconcile ──
def test_ocr03_shared_tag_coid_isolation_cross_account_ownership_and_long_tag_reconcile() -> None:
    from dataclasses import dataclass, field
    from decimal import Decimal

    from bt_api_base.contracts.models import (
        AmendOrderRequest,
        CancelOrderRequest,
        OrderRequest,
        OrderSide,
        OrderType,
    )
    from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus
    from bt_api_base.rate_limiter import RateLimiter

    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.live_route_driver import ZerodhaLiveRouteDriver
    from bt_api_zerodha.manifest import build_manifest
    from bt_api_zerodha.normalization import derive_zerodha_order_tag
    from tests.conftest import TEST_ACCESS_TOKEN, TEST_API_KEY, TEST_API_SECRET, TEST_USER_ID

    @dataclass
    class _Cfg:
        account_id: str = "ACCT_A"
        environment: str = "paper"
        write_enabled: bool = True
        options: dict[str, str] = field(default_factory=dict)

    long_coid = "strategy-alpha-breakout-entry-order-0001"
    hashed_tag = derive_zerodha_order_tag(long_coid)
    assert len(hashed_tag) == 20 and hashed_tag.startswith("ZK")

    wire_calls: list[tuple[str, str]] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        wire_calls.append((req.method, req.url.path))
        if req.method == "POST" and req.url.path == "/orders/regular":
            return httpx.Response(
                200, json={"status": "success", "data": {"order_id": "OID_OWNED_A"}}
            )
        if req.method == "GET" and req.url.path == "/orders":
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": [
                        {
                            "order_id": "OID_OWNED_A",
                            "exchange": "NSE",
                            "tradingsymbol": "INFY",
                            "transaction_type": "BUY",
                            "order_type": "LIMIT",
                            "status": "OPEN",
                            "quantity": 10,
                            "filled_quantity": 0,
                            "price": 1540.0,
                            "tag": "SHARED_GRP",
                        },
                        {
                            "order_id": "OID_EXT_2",
                            "exchange": "NSE",
                            "tradingsymbol": "TCS",
                            "transaction_type": "BUY",
                            "order_type": "LIMIT",
                            "status": "OPEN",
                            "quantity": 5,
                            "filled_quantity": 0,
                            "price": 3890.0,
                            "tag": "SHARED_GRP",
                        },
                        {
                            "order_id": "OID_HASHED_99",
                            "exchange": "NSE",
                            "tradingsymbol": "INFY",
                            "transaction_type": "SELL",
                            "order_type": "LIMIT",
                            "status": "OPEN",
                            "quantity": 4,
                            "filled_quantity": 0,
                            "price": 1555.0,
                            "tag": hashed_tag,
                        },
                    ],
                },
            )
        return httpx.Response(200, json={"status": "success", "data": {"order_id": "OID_OWNED_A"}})

    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]
    feed = ZerodhaRequestDataStock(
        environment="paper",
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        access_token=TEST_ACCESS_TOKEN,
        user_id=TEST_USER_ID,
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_handler),
    )

    with ZerodhaLiveRouteDriver(
        manifest=manifest,
        descriptor=desc,
        route_config=_Cfg(),
        feed=feed,
    ) as drv:
        writer = drv._direct_writer

        def _grant(acct: str, idx: int, coid: str | None = None) -> WriteAdmissionGrant:
            nid = drv.reserve_native_identity(account_id=acct, client_order_id=coid)
            return WriteAdmissionGrant(
                intent_id=f"ocr03-{idx}",
                route="ZERODHA___STK",
                session_generation=drv.current_session_generation(),
                native_identity=nid,
            )

        # 0. Cold crash-recovery: before fetch_open_orders, >20-char coid reconciles via ZK hash
        reconciled_cold = drv.get_order("ACCT_A", "NSE:INFY", client_order_id=long_coid)
        assert reconciled_cold is not None
        assert reconciled_cold.order_id == "OID_HASHED_99"
        assert reconciled_cold.client_order_id == long_coid
        assert writer.lookup_venue_order_id(long_coid, account_id="ACCT_A") == "OID_HASHED_99"

        # 1. ACCT_A places OID_OWNED_A with long client_order_id + explicit shared tag 'SHARED_GRP'
        p_out = drv.send_single_write(
            _grant("ACCT_A", 1, "MY_LONG_COID_ACCT_A_001"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                client_order_id="MY_LONG_COID_ACCT_A_001",
                strategy_id="STRAT_ALPHA",
                venue_extensions={"tag": "SHARED_GRP"},
            ),
        )
        assert p_out.status == WriteStatus.SENT

        # 2. fetch_open_orders with OID_EXT_2 sharing 'SHARED_GRP' preserves ACCT_A's coid!
        open_orders = drv.fetch_open_orders("ACCT_A")
        by_oid = {o.order_id: o for o in open_orders}
        assert by_oid["OID_OWNED_A"].client_order_id == "MY_LONG_COID_ACCT_A_001"
        assert by_oid["OID_EXT_2"].client_order_id == "SHARED_GRP"
        assert (
            writer.lookup_venue_order_id("MY_LONG_COID_ACCT_A_001", account_id="ACCT_A")
            == "OID_OWNED_A"
        )

        # 3. Cross-account ACCT_B amend/cancel on OID_OWNED_A rejects with 0 wire calls
        before_wire = len(wire_calls)
        am_cross_acct = drv.send_single_write(
            _grant("ACCT_B", 2),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id="OID_OWNED_A",
                new_price=Decimal("1541.00"),
            ),
        )
        assert am_cross_acct.status == WriteStatus.DEFINITE_REJECT
        assert am_cross_acct.error_code == "ORDER_ACCOUNT_MISMATCH"

        can_cross_acct = drv.send_single_write(
            _grant("ACCT_B", 3),
            "cancel_order",
            CancelOrderRequest(symbol="NSE:INFY", order_id="OID_OWNED_A"),
        )
        assert can_cross_acct.status == WriteStatus.DEFINITE_REJECT
        assert can_cross_acct.error_code == "ORDER_ACCOUNT_MISMATCH"
        assert len(wire_calls) == before_wire
        assert writer.lookup_venue_order_id("OID_OWNED_A", account_id="ACCT_B") is None
        assert writer.lookup_client_order_id("OID_OWNED_A", account_id="ACCT_B") is None
        assert writer.lookup_strategy_id("OID_OWNED_A", account_id="ACCT_B") is None

        # 4. get_order reconciles >20-char client_order_id against Kite's hashed ZK... tag!
        reconciled = drv.get_order("ACCT_A", "NSE:INFY", client_order_id=long_coid)
        assert reconciled is not None
        assert reconciled.order_id == "OID_HASHED_99"
        assert reconciled.client_order_id == long_coid
        assert writer.lookup_venue_order_id(long_coid, account_id="ACCT_A") == "OID_HASHED_99"


# ── OCR-04: Non-Blocking Async Token Resolution & Full Sync/Async Feed Parity ──
def test_ocr04_async_non_blocking_token_resolution_and_full_sync_async_parity() -> None:
    from datetime import UTC, datetime

    from bt_api_base.rate_limiter import RateLimiter

    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.symbol_codec import InstrumentTokenRegistry
    from tests.conftest import (
        TEST_ACCESS_TOKEN,
        TEST_API_KEY,
        TEST_API_SECRET,
        TEST_USER_ID,
        load_golden,
        load_golden_text,
    )

    sync_calls: list[str] = []
    async_calls: list[httpx.Request] = []

    def _sync_forbid_handler(req: httpx.Request) -> httpx.Response:
        sync_calls.append(req.url.path)
        if req.url.path == "/quote/ltp":
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": {"NSE:NEWSTOCK": {"instrument_token": 999001, "last_price": 500.0}},
                },
            )
        return httpx.Response(200, text=load_golden_text("positions.json"))

    class _MockAsyncTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            async_calls.append(request)
            path = request.url.path
            if path == "/quote/ltp":
                return httpx.Response(
                    200,
                    json={
                        "status": "success",
                        "data": {"NSE:NEWSTOCK": {"instrument_token": 999001, "last_price": 500.0}},
                    },
                )
            if path.startswith("/instruments/historical/"):
                return httpx.Response(200, text=load_golden_text("historical_candles.json"))
            if path == "/user/margins/equity":
                margins = load_golden("margins.json")
                return httpx.Response(
                    200, json={"status": "success", "data": margins["data"]["equity"]}
                )
            if path == "/portfolio/positions":
                return httpx.Response(200, text=load_golden_text("positions.json"))
            return httpx.Response(404, json={"status": "error", "message": path})

    async def _run() -> None:
        empty_reg = InstrumentTokenRegistry(initial={})
        async with ZerodhaRequestDataStock(
            environment="paper",
            api_key=TEST_API_KEY,
            api_secret=TEST_API_SECRET,
            access_token=TEST_ACCESS_TOKEN,
            user_id=TEST_USER_ID,
            token_registry=empty_reg,
            rate_limiter=RateLimiter([]),
            transport=httpx.MockTransport(_sync_forbid_handler),
            async_transport=_MockAsyncTransport(),
        ) as feed:
            # 1. async_get_kline on uncached symbol MUST resolve token via async_transport ONLY
            from_utc = datetime(2026, 12, 10, 4, 0, 0, tzinfo=UTC)  # 09:30:00 IST
            to_utc = datetime(2026, 12, 10, 4, 30, 0, tzinfo=UTC)  # 10:00:00 IST
            k_resp = await feed.async_get_kline(
                "NSE:NEWSTOCK",
                "1m",
                count=3,
                from_dt=from_utc,
                to_dt=to_utc,
                continuous="false",
                oi="false",
            )
            k_resp.init_data()
            assert len(k_resp.get_data()) == 3
            assert sync_calls == []
            assert empty_reg.get_token("NSE:NEWSTOCK") == 999001
            hist_req = async_calls[-1]
            assert hist_req.url.path == "/instruments/historical/999001/minute"
            q_str = hist_req.url.query.decode("utf-8")
            assert "2026-12-10+09%3A30%3A00" in q_str or "2026-12-10+09:30:00" in q_str
            assert "continuous=0" in q_str and "oi=0" in q_str

            # 2. async_get_balance & async_get_account honor segment='equity'
            b_resp = await feed.async_get_balance(segment="equity")
            b_resp.init_data()
            assert b_resp.get_data()[0].get_available_margin() == pytest.approx(245000.5)

            a_resp = await feed.async_get_account(segment="equity")
            a_resp.init_data()
            assert a_resp.get_data()[0].get_total_available_margin() == pytest.approx(245000.5)

            # 3. async_get_tick honors mode='ltp' and rejects invalid mode
            t_resp = await feed.async_get_tick("NSE:NEWSTOCK", mode="ltp")
            t_resp.init_data()
            assert t_resp.get_data()[0].get_last_price() == pytest.approx(500.0)

            with pytest.raises(ContractError, match="quote mode"):
                feed.get_tick("NSE:NEWSTOCK", mode="invalid_mode")
            with pytest.raises(ContractError, match="quote mode"):
                await feed.async_get_tick("NSE:NEWSTOCK", mode="invalid_mode")

            # 4. get_position & async_get_position honor bucket='day' and reject invalid bucket
            p_resp = await feed.async_get_position(bucket="day")
            p_resp.init_data()
            assert len(p_resp.get_data()) == 1

            with pytest.raises(ContractError, match="bucket"):
                feed.get_position(bucket="bogus")
            with pytest.raises(ContractError, match="bucket"):
                await feed.async_get_position(bucket="bogus")

            with pytest.raises(ContractError, match="count"):
                await feed.async_get_kline("NSE:NEWSTOCK", "1m", count=0)

    asyncio.run(_run())
