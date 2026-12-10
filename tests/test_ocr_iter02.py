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


# ── OCR-05: Local Paper Product-Bucket Isolation, SL/SL-M/IOC/FOK & Partial-Fill VWAP ──
def test_ocr05_paper_product_isolation_sl_slm_ioc_fok_and_partial_fill_vwap() -> None:
    from dataclasses import dataclass, field
    from datetime import UTC, datetime
    from decimal import Decimal

    from bt_api_base.contracts.errors import CapabilityNotSupportedError
    from bt_api_base.contracts.models import (
        OrderLifecycleStatus,
        OrderRequest,
        OrderSide,
        OrderType,
        PositionSnapshot,
        TickerSnapshot,
        TimeInForce,
    )
    from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus

    from bt_api_zerodha.live_route_driver import ZerodhaLiveRouteDriver
    from bt_api_zerodha.manifest import build_manifest

    @dataclass
    class _Cfg:
        account_id: str = "AB1234"
        environment: str = "paper"
        write_enabled: bool = True
        options: dict[str, str] = field(default_factory=lambda: {"initial_equity_inr": "100000"})

    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]

    def _grant(
        drv: ZerodhaLiveRouteDriver, idx: int, coid: str | None = None
    ) -> WriteAdmissionGrant:
        nid = drv.reserve_native_identity(account_id="AB1234", client_order_id=coid)
        return WriteAdmissionGrant(
            intent_id=f"ocr05-{idx}",
            route="ZERODHA___STK",
            session_generation=drv.current_session_generation(),
            native_identity=nid,
        )

    with ZerodhaLiveRouteDriver(manifest=manifest, descriptor=desc, route_config=_Cfg()) as drv:
        # 1. Seed both MIS (10) and CNC (4) on NSE:INFY -> zero cross-product overwrite
        now0 = datetime.now(UTC)
        drv.seed_positions(
            [
                PositionSnapshot(
                    route="ZERODHA___STK",
                    account_id="AB1234",
                    symbol="NSE:INFY",
                    position_side="LONG",
                    quantity=Decimal("10"),
                    quantity_unit="shares",
                    avg_entry_price=Decimal("1500.00"),
                    mark_price=Decimal("1550.00"),
                    unrealized_pnl=Decimal("500.00"),
                    observed_at_utc=now0,
                    venue_extensions={"product": "MIS"},
                ),
                PositionSnapshot(
                    route="ZERODHA___STK",
                    account_id="AB1234",
                    symbol="NSE:INFY",
                    position_side="LONG",
                    quantity=Decimal("4"),
                    quantity_unit="shares",
                    avg_entry_price=Decimal("1400.00"),
                    mark_price=Decimal("1550.00"),
                    unrealized_pnl=Decimal("600.00"),
                    observed_at_utc=now0,
                    venue_extensions={"product": "CNC"},
                ),
            ]
        )
        assert len(drv.fetch_positions("AB1234")) == 2

        drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:INFY",
                last_price=Decimal("1550.00"),
                bid_price=Decimal("1549.95"),
                ask_price=Decimal("1550.00"),
                observed_at_utc=now0,
            )
        )

        # CNC SELL of 6 shares MUST fail with HoldingException (only 4 CNC shares; MIS 10 isolated!)
        cnc_fail = drv.send_single_write(
            _grant(drv, 1, "OCR05-CNC-FAIL"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.SELL,
                order_type=OrderType.LIMIT,
                quantity=Decimal("6"),
                quantity_unit="shares",
                price=Decimal("1560.00"),
                client_order_id="OCR05-CNC-FAIL",
                venue_extensions={"product": "CNC"},
            ),
        )
        assert cnc_fail.status == WriteStatus.DEFINITE_REJECT
        assert cnc_fail.error_code == "HoldingException"

        # 2. TimeInForce.FOK MUST raise CapabilityNotSupportedError in local_paper too
        with pytest.raises(CapabilityNotSupportedError, match="FOK"):
            drv.send_single_write(
                _grant(drv, 2, "OCR05-FOK"),
                "place_order",
                OrderRequest(
                    symbol="NSE:INFY",
                    side=OrderSide.BUY,
                    order_type=OrderType.LIMIT,
                    quantity=Decimal("1"),
                    quantity_unit="shares",
                    price=Decimal("1540.00"),
                    time_in_force=TimeInForce.FOK,
                ),
            )

        # 3. Uncrossed TimeInForce.IOC order MUST immediately cancel and release locked margin
        ioc_out = drv.send_single_write(
            _grant(drv, 3, "OCR05-IOC"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("5"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                time_in_force=TimeInForce.IOC,
                client_order_id="OCR05-IOC",
            ),
        )
        assert ioc_out.status == WriteStatus.SENT
        assert ioc_out.order is not None
        assert ioc_out.order.status == OrderLifecycleStatus.CANCELED
        assert drv.fetch_balances("AB1234")[0].locked == Decimal("0")

        # 4. BUY STOP_LIMIT (stop=1560, price=1565) at ask=1550 stays OPEN until trigger >= 1560
        sl_out = drv.send_single_write(
            _grant(drv, 4, "OCR05-SL"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.STOP_LIMIT,
                quantity=Decimal("2"),
                quantity_unit="shares",
                price=Decimal("1565.00"),
                stop_price=Decimal("1560.00"),
                client_order_id="OCR05-SL",
            ),
        )
        assert sl_out.status == WriteStatus.SENT
        assert sl_out.order is not None
        assert sl_out.order.status == OrderLifecycleStatus.OPEN

        # BUY STOP_MARKET (stop=1560) also waits for trigger >= 1560
        slm_out = drv.send_single_write(
            _grant(drv, 5, "OCR05-SLM"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.STOP_MARKET,
                quantity=Decimal("2"),
                quantity_unit="shares",
                stop_price=Decimal("1560.00"),
                client_order_id="OCR05-SLM",
            ),
        )
        assert slm_out.status == WriteStatus.SENT
        assert slm_out.order is not None
        assert slm_out.order.status == OrderLifecycleStatus.OPEN

        # Move market to 1561.00 (>= 1560 trigger, <= 1565 limit) -> SL and SL-M trigger & fill
        drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:INFY",
                last_price=Decimal("1561.00"),
                bid_price=Decimal("1560.95"),
                ask_price=Decimal("1561.00"),
                observed_at_utc=datetime.now(UTC),
            )
        )
        sl_final = drv.get_order("AB1234", "NSE:INFY", client_order_id="OCR05-SL")
        slm_final = drv.get_order("AB1234", "NSE:INFY", client_order_id="OCR05-SLM")
        assert sl_final is not None and sl_final.status == OrderLifecycleStatus.FILLED
        assert slm_final is not None and slm_final.status == OrderLifecycleStatus.FILLED

        # 5. Partial-fill resting completion settles only remaining shares with exact VWAP
        p_rest = drv.send_single_write(
            _grant(drv, 6, "OCR05-PART"),
            "place_order",
            OrderRequest(
                symbol="NSE:TCS",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("3800.00"),
                client_order_id="OCR05-PART",
            ),
        )
        assert p_rest.order is not None
        # Simulate first partial fill of 4 shares @ 3790.00
        with drv._lock:
            p_mid, _, _ = drv._apply_paper_fill_locked(
                order=p_rest.order,
                fill_price=Decimal("3790.00"),
                fill_qty=Decimal("4"),
                now_utc=datetime.now(UTC),
            )
        assert p_mid.status == OrderLifecycleStatus.PARTIALLY_FILLED
        assert p_mid.filled_quantity == Decimal("4")

        # Seed crossing ticker @ 3800.00 -> fills remaining 6 shares (total 10, VWAP = 3796.00)
        drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:TCS",
                last_price=Decimal("3800.00"),
                bid_price=Decimal("3799.95"),
                ask_price=Decimal("3800.00"),
                observed_at_utc=datetime.now(UTC),
            )
        )
        tcs_ord = drv.get_order("AB1234", "NSE:TCS", client_order_id="OCR05-PART")
        assert tcs_ord is not None
        assert tcs_ord.status == OrderLifecycleStatus.FILLED
        assert tcs_ord.filled_quantity == Decimal("10")
        assert tcs_ord.avg_fill_price == Decimal("3796.00")
        tcs_pos = [p for p in drv.fetch_positions("AB1234") if p.symbol == "NSE:TCS"]
        assert len(tcs_pos) == 1
        assert tcs_pos[0].quantity == Decimal("10")


# ── OCR-06: Container Cross-Symbol Isolation, Depth BBO Aggregation & Bar OI ──
def test_ocr06_container_cross_symbol_isolation_depth_bbo_aggregation_and_bar_oi() -> None:
    from decimal import Decimal

    from bt_api_zerodha.containers import (
        ZerodhaBarData,
        ZerodhaOrderBookData,
        ZerodhaPositionData,
        ZerodhaSymbolData,
        ZerodhaTickerData,
    )
    from tests.conftest import load_golden_text

    # 1. ZerodhaPositionData(positions_json, "NSE:TCS") MUST NOT contaminate with NSE:INFY
    missing_pos = ZerodhaPositionData(
        load_golden_text("positions.json"),
        "NSE:TCS",
        "STK",
        False,
    ).init_data()
    assert missing_pos.get_position_volume() == pytest.approx(0.0)
    assert missing_pos.get_position_side() == "NET"

    # Ambiguous bare symbol 'SBIN' across NSE + BSE rows returns empty instead of wrong exchange
    dual_sbin = {
        "data": {
            "net": [
                {"exchange": "BSE", "tradingsymbol": "SBIN", "quantity": 12, "average_price": 800},
                {"exchange": "NSE", "tradingsymbol": "SBIN", "quantity": 25, "average_price": 810},
            ]
        }
    }
    amb_pos = ZerodhaPositionData(dual_sbin, "SBIN", "STK", True).init_data()
    assert amb_pos.get_position_volume() == pytest.approx(0.0)
    exact_nse = ZerodhaPositionData(dual_sbin, "NSE:SBIN", "STK", True).init_data()
    assert exact_nse.get_position_volume() == pytest.approx(25.0)

    csv_dual = (
        "instrument_token,tradingsymbol,tick_size,lot_size,exchange\n"
        "779521,SBIN,0.05,1,NSE\n"
        "128028676,SBIN,0.05,1,BSE\n"
    )
    amb_sym = ZerodhaSymbolData(csv_dual, False, target_symbol="SBIN").init_data()
    assert amb_sym.instrument_token is None
    bse_sym = ZerodhaSymbolData(csv_dual, False, target_symbol="BSE:SBIN").init_data()
    assert bse_sym.instrument_token == 128028676

    # 2. Split depth levels at top bid/ask aggregate identically in TickerData & OrderBookData
    split_quote = {
        "status": "success",
        "data": {
            "NSE:INFY": {
                "instrument_token": 408065,
                "last_price": 1548.5,
                "depth": {
                    "buy": [
                        {"price": 1548.45, "quantity": 120, "orders": 2},
                        {"price": 1548.45, "quantity": 80, "orders": 3},
                    ],
                    "sell": [
                        {"price": 1548.50, "quantity": 40, "orders": 1},
                        {"price": 1548.50, "quantity": 55, "orders": 2},
                    ],
                },
            }
        },
    }
    tk = ZerodhaTickerData(split_quote, "NSE:INFY", "STK", True).init_data()
    ob = ZerodhaOrderBookData(split_quote, "NSE:INFY", "STK", True).init_data()
    assert tk.extract_decimals_inr()["bid_size"] == Decimal("200")
    assert tk.extract_decimals_inr()["ask_size"] == Decimal("95")
    assert tk.get_bid_volume() == pytest.approx(ob.get_bid_volume_list()[0])
    assert tk.get_ask_volume() == pytest.approx(ob.get_ask_volume_list()[0])

    # 3. ZerodhaBarData & project_zerodha_bar_snapshots clamp full OHLC envelope & export OI
    from bt_api_zerodha.containers.bars import project_zerodha_bar_snapshots

    inverted_row = [["2026-12-10T09:15:00+0530", 1545.0, 1543.0, 1550.0, 1548.0, 12000, 350000]]
    bar = ZerodhaBarData(inverted_row, "NFO:NIFTY26DECFUT", "STK", True).init_data()
    bar.freeze()
    assert bar.get_high_price() == pytest.approx(1550.0)
    assert bar.get_low_price() == pytest.approx(1543.0)
    assert bar.get_open_interest() == pytest.approx(350000.0)
    assert bar.get_all_data()["open_interest"] == pytest.approx(350000.0)
    bar_snaps = project_zerodha_bar_snapshots(
        inverted_row,
        route="ZERODHA___STK",
        symbol="NFO:NIFTY26DECFUT",
        timeframe="1m",
    )
    assert len(bar_snaps) == 1
    assert bar_snaps[0].high == Decimal("1550.0")
    assert bar_snaps[0].low == Decimal("1543.0")


# ── OCR-07: Negative Net Margin Clamping, Numeric Fill Cursor Sort & IST Timestamp Parsing ──
def test_ocr07_negative_net_margin_clamping_numeric_fill_cursor_and_timestamp_parsing() -> None:
    from dataclasses import dataclass, field
    from decimal import Decimal
    from zoneinfo import ZoneInfo

    from bt_api_base.rate_limiter import RateLimiter

    from bt_api_zerodha.containers import extract_kite_margins_metrics
    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.live_route_driver import ZerodhaLiveRouteDriver
    from bt_api_zerodha.manifest import build_manifest
    from bt_api_zerodha.normalization import parse_zerodha_timestamp_utc
    from tests.conftest import TEST_ACCESS_TOKEN, TEST_API_KEY, TEST_API_SECRET, TEST_USER_ID

    # 1. Negative 'net' margin deficit MUST clamp available_margin to 0 (never fall back to cash!)
    deficit_payload = {
        "status": "success",
        "data": {
            "equity": {
                "enabled": True,
                "net": -30000.0,
                "available": {
                    "cash": 100000.0,
                    "opening_balance": 100000.0,
                    "live_balance": 85000.0,
                    "collateral": 0.0,
                    "adhoc_margin": 0.0,
                    "intraday_payin": 0.0,
                },
                "utilised": {"debits": 130000.0},
            }
        },
    }
    metrics = extract_kite_margins_metrics(deficit_payload, segment="equity")
    assert metrics["available_margin"] == Decimal("0")
    assert metrics["used_margin"] == Decimal("130000.0")

    # Also when 'net' is omitted and live_balance is negative, clamp to 0 instead of cash
    no_net_deficit = {
        "enabled": True,
        "available": {"cash": 50000.0, "live_balance": -5000.0},
        "utilised": {"debits": 55000.0},
    }
    assert extract_kite_margins_metrics(no_net_deficit)["available_margin"] == Decimal("0")

    # 2. Same-ms numeric trade_ids ('99' vs '100') sort numerically & advance cursor cleanly
    @dataclass
    class _Cfg:
        account_id: str = "AB1234"
        environment: str = "paper"
        write_enabled: bool = False
        options: dict[str, str] = field(default_factory=dict)

    def _trades_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/trades":
            return httpx.Response(
                200,
                json={
                    "status": "success",
                    "data": [
                        {
                            "trade_id": "100",
                            "order_id": "OID_1",
                            "exchange": "NSE",
                            "tradingsymbol": "INFY",
                            "average_price": 1548.5,
                            "quantity": 5,
                            "transaction_type": "BUY",
                            "fill_timestamp": "2026-12-10 09:24:25",
                        },
                        {
                            "trade_id": "99",
                            "order_id": "OID_1",
                            "exchange": "NSE",
                            "tradingsymbol": "INFY",
                            "average_price": 1548.0,
                            "quantity": 3,
                            "transaction_type": "BUY",
                            "fill_timestamp": "2026-12-10 09:24:25",
                        },
                    ],
                },
            )
        return httpx.Response(200, json={"status": "success", "data": []})

    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]
    feed = ZerodhaRequestDataStock(
        environment="paper",
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        access_token=TEST_ACCESS_TOKEN,
        user_id=TEST_USER_ID,
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_trades_handler),
    )
    with ZerodhaLiveRouteDriver(
        manifest=manifest, descriptor=desc, route_config=_Cfg(), feed=feed
    ) as drv:
        fills, cur1 = drv.fetch_fills("AB1234")
        assert [f.fill_id for f in fills] == ["99", "100"]
        assert cur1 is not None and cur1.endswith(":100")
        fills2, cur2 = drv.fetch_fills("AB1234", cursor=cur1)
        assert fills2 == ()
        assert cur2 == cur1

    # 3. Fractional epoch strings, Decimal epochs, and Kite IST 'HH:MM:SS' strings parse cleanly
    dt_frac = parse_zerodha_timestamp_utc("1733803200.5")
    assert dt_frac.timestamp() == pytest.approx(1733803200.5)
    dt_dec = parse_zerodha_timestamp_utc(Decimal("1733803200.25"))
    assert dt_dec.timestamp() == pytest.approx(1733803200.25)

    ist = ZoneInfo("Asia/Kolkata")
    dt_time_only = parse_zerodha_timestamp_utc("09:24:25")
    dt_in_ist = dt_time_only.astimezone(ist)
    assert (dt_in_ist.hour, dt_in_ist.minute, dt_in_ist.second) == (9, 24, 25)


# ── OCR-08: WS Interruptible Stop, Error Redaction, %3D Secret Scrub & Transient Probe ──
def test_ocr08_ws_interruptible_stop_error_redaction_and_transient_probe_resilience() -> None:
    import json
    import sys
    import threading
    import time
    import types
    import uuid

    from bt_api_base.adapter.security import CredentialBinding
    from bt_api_base.rate_limiter import RateLimiter

    from bt_api_zerodha.errors import redact_zerodha_sensitive_data
    from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
    from bt_api_zerodha.typed_ports import create_zerodha_market_session_port
    from bt_api_zerodha.websocket import ZerodhaMarketStream

    key_id = f"k8_{uuid.uuid4().hex[:10]}"
    sec_id = f"s8_{uuid.uuid4().hex[:12]}"
    acc_id = f"a8_{uuid.uuid4().hex[:16]}"
    req_tok = f"rt8_{uuid.uuid4().hex[:14]}"

    # 1. URL percent-encoded query secrets (%3D...%26) MUST be redacted
    encoded_trace = (
        f"callback%3Frequest_token%3D{req_tok}%26status%3Dsuccess%26access_token%3D{acc_id}%26v%3D3"
    )
    scrubbed = redact_zerodha_sensitive_data(encoded_trace)
    assert req_tok not in scrubbed
    assert acc_id not in scrubbed
    assert "status%3Dsuccess" in scrubbed

    # 2. ZerodhaMarketStream redacts last_error, raises ContractError on bad JSON, & stops fast
    binding = CredentialBinding(
        venue="ZERODHA",
        api_key=key_id,
        api_secret=sec_id,
        extra_secrets={"access_token": acc_id},
    )
    ws_stream = ZerodhaMarketStream(credential_binding=binding)
    ws_stream.start()

    with pytest.raises(ContractError, match="Malformed Kite WS JSON"):
        ws_stream.handle_raw_frame("{not-valid-json")

    ws_stream.handle_raw_frame(
        json.dumps({"type": "error", "data": f"Handshake failed access_token={acc_id}"})
    )
    assert ws_stream.recovery_required is True
    assert ws_stream.last_error is not None
    assert acc_id not in ws_stream.last_error

    # Verify stop() interrupts reconnect backoff sleep immediately (< 0.5s, not 2.0s)
    entered_backoff = threading.Event()
    fake_ws_mod = types.ModuleType("websocket")

    def _fail_connect(*_args: object, **_kwargs: object) -> object:
        entered_backoff.set()
        raise RuntimeError(f"Dial failed access_token%3D{acc_id}%26v%3D3")

    fake_ws_mod.create_connection = _fail_connect  # type: ignore[attr-defined]
    prev_mod = sys.modules.get("websocket")
    sys.modules["websocket"] = fake_ws_mod
    net_stream = ZerodhaMarketStream(
        credential_binding=binding,
        connect_network=True,
    )
    try:
        net_stream.start()
        assert entered_backoff.wait(timeout=1.5) is True
        time.sleep(0.05)
        t0 = time.monotonic()
        net_stream.stop()
        elapsed = time.monotonic() - t0
        assert elapsed < 0.8
        assert net_stream.last_error is not None
        assert acc_id not in net_stream.last_error
    finally:
        net_stream.stop()
        if prev_mod is None:
            sys.modules.pop("websocket", None)
        else:
            sys.modules["websocket"] = prev_mod

    # 3. Transient HTTP 429 or 502 on /quote/ltp MUST NOT latch _paid_access_denied
    probe_mode = "429"

    def _probe_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path == "/quote/ltp":
            if probe_mode == "429":
                return httpx.Response(
                    429,
                    json={
                        "status": "error",
                        "error_type": "TooManyRequests",
                        "message": "Too many requests",
                    },
                )
            if probe_mode == "502":
                return httpx.Response(
                    502,
                    json={
                        "status": "error",
                        "error_type": "NetworkException",
                        "message": "OMS gateway blip",
                    },
                )
            if probe_mode == "403_perm":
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
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_probe_handler),
    ) as feed:
        mkt_port = create_zerodha_market_session_port(feed)
        assert mkt_port.verify_paid_market_data_access() is False
        assert mkt_port.is_market_ready() is True

        probe_mode = "502"
        assert mkt_port.verify_paid_market_data_access() is False
        assert mkt_port.is_market_ready() is True

        probe_mode = "403_perm"
        assert mkt_port.verify_paid_market_data_access() is False
        assert mkt_port.is_market_ready() is False

        probe_mode = "200"
        assert mkt_port.verify_paid_market_data_access() is True
        assert mkt_port.is_market_ready() is True


# ── OCR-09: Token Registry Bijection, Bool Guards, Segment Aliases & Multi-Colon Auth ──
def test_ocr09_token_registry_bijection_bool_guards_segment_aliases_and_multicolon_auth() -> None:
    import uuid

    from bt_api_zerodha.auth import extract_zerodha_credentials, has_usable_kite_session
    from bt_api_zerodha.instrument_rules import project_zerodha_instrument_rules
    from bt_api_zerodha.symbol_codec import (
        InstrumentTokenRegistry,
        compute_instrument_token,
        exchange_from_instrument_token,
    )

    with pytest.raises(ContractError):
        compute_instrument_token("NSE", True)
    with pytest.raises(ContractError):
        exchange_from_instrument_token(True)

    reg = InstrumentTokenRegistry(initial={})
    with pytest.raises(ContractError):
        reg.register("NSE:INFY", True)
    with pytest.raises(ContractError):
        reg.get_symbol(True)

    reg.register("NFO:NIFTY26NOVFUT", 5720322)
    assert reg.get_token("NFO:NIFTY26NOVFUT") == 5720322
    assert reg.get_symbol(5720322) == "NFO:NIFTY26NOVFUT"

    reg.register("NFO:NIFTY26DECFUT", 5720322)
    assert reg.get_symbol(5720322) == "NFO:NIFTY26DECFUT"
    assert reg.get_token("NFO:NIFTY26NOVFUT") is None

    reg.register("NFO:NIFTY26DECFUT", 5799999)
    assert reg.get_token("NFO:NIFTY26DECFUT") == 5799999
    assert reg.get_symbol(5720322) is None

    alias_rows = [
        {
            "instrument_token": 5720322,
            "tradingsymbol": "NIFTY26DECFUT",
            "tick_size": "0.05",
            "lot_size": "75",
            "instrument_type": "FUT",
            "segment": "NFO-FUT",
        },
        {
            "instrument_token": 412678,
            "tradingsymbol": "USDINR26DECFUT",
            "tick_size": "0.0025",
            "lot_size": "1",
            "instrument_type": "FUT",
            "segment": "BSECDS",
        },
    ]
    specs = project_zerodha_instrument_rules(alias_rows)
    assert [s.instrument_id.canonical_symbol for s in specs] == [
        "NFO:NIFTY26DECFUT",
        "BCD:USDINR26DECFUT",
    ]

    k_id = f"k9_{uuid.uuid4().hex[:8]}"
    tok_id = f"t9_{uuid.uuid4().hex[:16]}"
    malformed_kw = {"access_token": f"{k_id}:{k_id}:{tok_id}"}
    bad_binding = extract_zerodha_credentials(malformed_kw)
    assert bad_binding.api_key is None
    assert has_usable_kite_session(bad_binding) is False


# ── OCR-10: PR CI Package Metadata Check (twine --strict) & Pytest strict_markers ──
def test_ocr10_ci_twine_strict_check_and_pyproject_strict_markers() -> None:
    import tomllib
    from pathlib import Path

    repo_root = Path(__file__).resolve().parent.parent
    pyproject_data = tomllib.loads((repo_root / "pyproject.toml").read_text(encoding="utf-8"))
    dev_deps = pyproject_data["project"]["optional-dependencies"]["dev"]
    assert any(dep.startswith("twine") for dep in dev_deps)
    assert "--strict-markers" in pyproject_data["tool"]["pytest"]["ini_options"]["addopts"]

    ci_text = (repo_root / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python -m twine check --strict dist/*" in ci_text
