"""Tests for `ZerodhaDirectWriteProvider` single-attempt guard, SUBMITTED & EXECUTION_UNKNOWN."""

from __future__ import annotations

from decimal import Decimal

import httpx
import pytest
from bt_api_base.contracts.errors import (
    CapabilityNotSupportedError,
    WriteAdmissionDeniedError,
)
from bt_api_base.contracts.models import (
    AmendOrderRequest,
    CancelOrderRequest,
    OrderLifecycleStatus,
    OrderRequest,
    OrderSide,
    OrderType,
    TimeInForce,
)
from bt_api_base.contracts.write_safety import WriteAdmissionGrant, WriteStatus
from bt_api_base.rate_limiter import RateLimiter

from bt_api_zerodha.direct_write_provider import ZerodhaDirectWriteProvider
from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
from bt_api_zerodha.symbol_codec import build_default_zerodha_specs
from tests.conftest import (
    TEST_ACCESS_TOKEN,
    TEST_API_KEY,
    TEST_API_SECRET,
    TEST_USER_ID,
    build_mock_feed,
    load_golden,
)


def _issue_grant(
    writer: ZerodhaDirectWriteProvider,
    *,
    intent_id: str,
    account_id: str = "AB1234",
    client_order_id: str | None = None,
) -> WriteAdmissionGrant:
    native = writer.reserve_native_identity(account_id=account_id, client_order_id=client_order_id)
    return WriteAdmissionGrant(
        intent_id=intent_id,
        route="ZERODHA___STK",
        session_generation=writer.current_session_generation(),
        native_identity=native,
    )


def test_single_use_grant_and_place_amend_cancel_lifecycle_never_auto_fills() -> None:
    wire_requests: list[httpx.Request] = []
    feed = build_mock_feed(environment="paper", on_request=wire_requests.append)
    specs = build_default_zerodha_specs("STK")
    writer = ZerodhaDirectWriteProvider(
        feed,
        route="ZERODHA___STK",
        spec_resolver=specs.get,
    )
    try:
        req = OrderRequest(
            symbol="NSE:INFY",
            side=OrderSide.BUY,
            order_type=OrderType.LIMIT,
            quantity=Decimal("10"),
            quantity_unit="shares",
            price=Decimal("1540.00"),
            client_order_id="ZK-ORD-001",
        )
        grant = _issue_grant(writer, intent_id="intent-1", client_order_id="ZK-ORD-001")
        out = writer.send_single_write(grant, "place_order", req)

        assert out.status == WriteStatus.SENT
        assert out.execution_unknown is False
        assert out.order is not None
        # CRITICAL: Fixes legacy runtime/feed.py:141-178 bug that hardcoded "filled"!
        assert out.order.status == OrderLifecycleStatus.SUBMITTED
        assert out.order.filled_quantity == Decimal("0")
        assert out.order.order_id == "220303000308932"
        assert len(wire_requests) == 1

        # Re-using a consumed WriteAdmissionGrant MUST raise WriteAdmissionDeniedError
        with pytest.raises(WriteAdmissionDeniedError, match="already consumed"):
            writer.send_single_write(grant, "place_order", req)
        assert len(wire_requests) == 1

        # Stale session generation grant MUST raise WriteAdmissionDeniedError
        stale_grant = _issue_grant(writer, intent_id="intent-stale")
        writer.bump_session_generation()
        with pytest.raises(WriteAdmissionDeniedError, match="generation"):
            writer.send_single_write(stale_grant, "place_order", req)

        # Atomic Amend (`PUT /orders/regular/220303000308932`)
        amend_out = writer.send_single_write(
            _issue_grant(writer, intent_id="intent-2"),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                client_order_id="ZK-ORD-001",
                new_price=Decimal("1541.05"),
            ),
        )
        assert amend_out.status == WriteStatus.SENT
        assert amend_out.order is not None
        assert amend_out.order.price == Decimal("1541.05")
        assert wire_requests[-1].method == "PUT"
        assert wire_requests[-1].url.path == "/orders/regular/220303000308932"

        # Cancel (`DELETE /orders/regular/220303000308932`)
        cancel_out = writer.send_single_write(
            _issue_grant(writer, intent_id="intent-3"),
            "cancel_order",
            CancelOrderRequest(
                symbol="NSE:INFY",
                client_order_id="ZK-ORD-001",
            ),
        )
        assert cancel_out.status == WriteStatus.SENT
        assert cancel_out.order is not None
        assert cancel_out.order.status == OrderLifecycleStatus.CANCELED
        assert wire_requests[-1].method == "DELETE"
        assert wire_requests[-1].url.path == "/orders/regular/220303000308932"
    finally:
        feed.disconnect()


@pytest.mark.parametrize("failure_mode", ["read_timeout", "http_502_network", "http_500_general"])
def test_post_wire_timeout_and_5xx_return_execution_unknown_with_single_wire_attempt(
    failure_mode: str,
) -> None:
    wire_attempts = 0
    errors = load_golden("errors.json")

    def _ambiguous_handler(request: httpx.Request) -> httpx.Response:
        nonlocal wire_attempts
        wire_attempts += 1
        if failure_mode == "read_timeout":
            raise httpx.ReadTimeout("OMS socket timed out after send", request=request)
        if failure_mode == "http_502_network":
            return httpx.Response(502, json=errors["oms_network_ambiguous"])
        return httpx.Response(500, json=errors["general_server_ambiguous"])

    feed = ZerodhaRequestDataStock(
        environment="paper",
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        access_token=TEST_ACCESS_TOKEN,
        user_id=TEST_USER_ID,
        max_read_retries=3,
        rate_limiter=RateLimiter([]),
        transport=httpx.MockTransport(_ambiguous_handler),
    )
    writer = ZerodhaDirectWriteProvider(feed, route="ZERODHA___STK")
    try:
        out = writer.send_single_write(
            _issue_grant(writer, intent_id=f"amb-{failure_mode}"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("5"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
            ),
        )
        assert wire_attempts == 1
        assert out.status == WriteStatus.EXECUTION_UNKNOWN
        assert out.execution_unknown is True
    finally:
        feed.disconnect()


def test_pre_dispatch_definite_rejects_and_unsupported_capabilities_make_zero_wire_calls() -> None:
    wire_requests: list[httpx.Request] = []
    feed = build_mock_feed(environment="paper", on_request=wire_requests.append)
    specs = build_default_zerodha_specs("STK")
    writer = ZerodhaDirectWriteProvider(
        feed,
        route="ZERODHA___STK",
        spec_resolver=specs.get,
    )
    try:
        # 1. Discontinued Bracket Order (`variety='bo'`) -> DEFINITE_REJECT, 0 wire calls
        bo_out = writer.send_single_write(
            _issue_grant(writer, intent_id="rej-bo"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("1"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                venue_extensions={"variety": "bo"},
            ),
        )
        assert bo_out.status == WriteStatus.DEFINITE_REJECT
        assert bo_out.execution_unknown is False

        # 2. Explicit `tag` > 20 characters -> DEFINITE_REJECT, 0 wire calls
        tag_out = writer.send_single_write(
            _issue_grant(writer, intent_id="rej-tag"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("1"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                venue_extensions={"tag": "TAG_LONGER_THAN_TWENTY_CHARS"},
            ),
        )
        assert tag_out.status == WriteStatus.DEFINITE_REJECT

        # 3. Unaligned tick price (`1540.03` vs `0.05` tick) -> DEFINITE_REJECT, 0 wire calls
        tick_out = writer.send_single_write(
            _issue_grant(writer, intent_id="rej-tick"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("1"),
                quantity_unit="shares",
                price=Decimal("1540.03"),
            ),
        )
        assert tick_out.status == WriteStatus.DEFINITE_REJECT

        # 4. `post_only=True` -> DEFINITE_REJECT, 0 wire calls
        po_out = writer.send_single_write(
            _issue_grant(writer, intent_id="rej-po"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.POST_ONLY,
                quantity=Decimal("1"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                post_only=True,
            ),
        )
        assert po_out.status == WriteStatus.DEFINITE_REJECT

        # 5. `TimeInForce.FOK` & `cancel_all` -> CapabilityNotSupportedError, 0 wire calls
        with pytest.raises(CapabilityNotSupportedError, match="FOK"):
            writer.send_single_write(
                _issue_grant(writer, intent_id="cap-fok"),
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

        with pytest.raises(CapabilityNotSupportedError, match="cancel_all"):
            writer.send_single_write(
                _issue_grant(writer, intent_id="cap-ca"),
                "cancel_all",
                None,
            )

        assert wire_requests == []
    finally:
        feed.disconnect()
