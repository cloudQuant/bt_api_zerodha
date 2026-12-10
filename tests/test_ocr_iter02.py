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
