"""Tests for `ZerodhaLiveRouteDriver`, typed ports, Personal plan boundary, local paper & L2."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from decimal import Decimal

import pytest
from bt_api_base.contracts.errors import CapabilityNotSupportedError, ContractError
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
from bt_api_zerodha.typed_ports import (
    create_zerodha_account_session_port,
    create_zerodha_identity_assurance_port,
    create_zerodha_market_session_port,
    create_zerodha_order_position_evidence_port,
)
from tests.conftest import build_mock_feed


@dataclass
class _StubRouteConfig:
    account_id: str = "AB1234"
    environment: str = "paper"
    write_enabled: bool = True
    options: dict[str, str] = field(default_factory=dict)


def _driver_grant(
    driver: ZerodhaLiveRouteDriver,
    *,
    intent_id: str,
    account_id: str = "AB1234",
    client_order_id: str | None = None,
) -> WriteAdmissionGrant:
    native = driver.reserve_native_identity(account_id=account_id, client_order_id=client_order_id)
    return WriteAdmissionGrant(
        intent_id=intent_id,
        route="ZERODHA___STK",
        session_generation=driver.current_session_generation(),
        native_identity=native,
    )


def test_live_route_driver_remote_wire_12_plus_methods_and_all_typed_ports() -> None:
    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]
    feed = build_mock_feed(environment="paper")

    with ZerodhaLiveRouteDriver(
        manifest=manifest,
        descriptor=desc,
        route_config=_StubRouteConfig(environment="paper", write_enabled=True),
        feed=feed,
    ) as driver:
        assert driver.active_backend == "venue_mock"

        # 1. get_instrument_spec (`force_refresh=True` loads gzipped `/instruments` CSV)
        spec = driver.get_instrument_spec("NFO:NIFTY26DEC24500CE", force_refresh=True)
        assert spec.tick_size == Decimal("0.05")
        assert spec.lot_size == Decimal("75")
        assert spec.instrument_id.conid == 5720578
        assert spec.instrument_id.strike == Decimal("24500")

        # 2. get_ticker (`GET /quote?i=NSE:INFY`)
        tk = driver.get_ticker("NSE:INFY")
        assert tk.last_price == Decimal("1548.5")
        assert tk.bid_price == Decimal("1548.45")
        assert tk.ask_price == Decimal("1548.5")

        # 3. get_orderbook (`GET /quote?i=NSE:INFY` 5-level depth)
        ob = driver.get_orderbook("NSE:INFY", depth=5)
        assert len(ob.bids) == 5
        assert ob.bids[0][0] == Decimal("1548.45")
        assert ob.asks[0][0] == Decimal("1548.5")

        # 4. get_bars (`GET /instruments/historical/408065/minute`)
        bars = driver.get_bars("NSE:INFY", "1m", limit=3)
        assert len(bars) == 3
        assert bars[0].open == Decimal("1538.0")
        assert bars[-1].close == Decimal("1548.5")

        # 5. fetch_balances & 6. get_account_summary (`GET /user/margins` equity + commodity)
        bals = driver.fetch_balances("AB1234")
        assert len(bals) == 1
        assert bals[0].currency == "INR"
        assert bals[0].available == Decimal("345000.5")
        assert bals[0].locked == Decimal("29999.5")

        summary = driver.get_account_summary("AB1234")
        assert summary.valuation_currency == "INR"
        assert summary.available_margin == Decimal("345000.5")
        assert summary.equity == bals[0].total + Decimal("1250.25")

        # 7. fetch_positions (`GET /portfolio/positions` — fixes legacy constant `[]` bug!)
        positions = driver.fetch_positions("AB1234")
        assert len(positions) == 1
        assert positions[0].symbol == "NSE:INFY"
        assert positions[0].quantity == Decimal("20")
        assert positions[0].unrealized_pnl == Decimal("170.0")

        # 8. fetch_holdings (`GET /portfolio/holdings` Demat equity holdings)
        holdings = driver.fetch_holdings("AB1234")
        assert len(holdings) == 1
        assert holdings[0].symbol == "BSE:SBIN"
        assert holdings[0].quantity == Decimal("16")
        assert holdings[0].venue_extensions["isin"] == "INE062A01020"

        # 9. fetch_open_orders (`GET /orders` active statuses)
        open_orders = driver.fetch_open_orders("AB1234")
        assert len(open_orders) == 1
        assert open_orders[0].order_id == "220303000308932"
        assert open_orders[0].status == OrderLifecycleStatus.OPEN

        # 10. fetch_fills (`GET /trades` + monotonic cursor pagination)
        fills, cur = driver.fetch_fills("AB1234")
        assert len(fills) == 1
        assert fills[0].fill_id == "10000011"
        assert fills[0].price == Decimal("812.4")
        fills_after, _ = driver.fetch_fills("AB1234", cursor=cur)
        assert fills_after == ()

        # 11. get_order (by `order_id` -> `/orders/{id}` latest stage, and by `tag` -> `/orders`)
        ord_detail = driver.get_order("AB1234", "NSE:INFY", order_id="220303000308932")
        assert ord_detail is not None
        assert ord_detail.order_id == "220303000308932"
        assert ord_detail.status == OrderLifecycleStatus.OPEN

        ord_by_tag = driver.get_order("AB1234", "NSE:SBIN", client_order_id="ZKTAG002")
        assert ord_by_tag is not None
        assert ord_by_tag.status == OrderLifecycleStatus.FILLED

        # 12. subscribe_symbols_batch, export_hot_state, raw_target
        assert driver.subscribe_symbols_batch(["NSE:INFY", "NSE:SBIN"]) == (
            "NSE:INFY",
            "NSE:SBIN",
        )
        hot = driver.export_hot_state()
        assert hot["execution_backend"] == "venue_mock"
        assert driver.raw_target() is feed

        # Verify all typed ports against mock feed before close
        acct_port = create_zerodha_account_session_port(feed)
        assert acct_port.verify_once() is True
        assert acct_port.is_ready() is True
        assert acct_port.refresh_and_bump() is True
        assert acct_port.session_generation() == 2

        mkt_port = create_zerodha_market_session_port(feed)
        assert mkt_port.is_market_ready() is True
        assert mkt_port.verify_paid_market_data_access() is True

        id_port = create_zerodha_identity_assurance_port(
            feed, account_id="AB1234", expected_user_id="AB1234"
        )
        assert id_port.verify_account_identity("AB1234", "paper") is True
        assert id_port.verify_account_identity("AB1234", "sandbox") is False

        ev_port = create_zerodha_order_position_evidence_port(feed, account_id="AB1234")
        assert ev_port.has_authoritative_cut("AB1234") is True


def test_personal_free_plan_keeps_market_data_unavailable_while_orders_and_margins_work() -> None:
    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]
    feed = build_mock_feed(environment="paper")

    with ZerodhaLiveRouteDriver(
        manifest=manifest,
        descriptor=desc,
        route_config=_StubRouteConfig(
            environment="paper",
            write_enabled=True,
            options={"kite_plan": "personal"},
        ),
        feed=feed,
    ) as personal_drv:
        # Margins, positions, and orders remain available on Kite Connect Personal (Free)
        assert personal_drv.fetch_balances("AB1234")[0].available == Decimal("345000.5")
        assert len(personal_drv.fetch_positions("AB1234")) == 1

        # Market quotes, historical candles, and WS subscription stay unavailable on Personal plan
        with pytest.raises(CapabilityNotSupportedError, match="Personal"):
            personal_drv.get_ticker("NSE:INFY")
        with pytest.raises(CapabilityNotSupportedError, match="Personal"):
            personal_drv.get_bars("NSE:INFY", "1m", limit=5)
        with pytest.raises(CapabilityNotSupportedError, match="Personal"):
            personal_drv.subscribe_symbols_batch(["NSE:INFY"])


def test_production_write_guard_and_isolated_local_paper_resting_orders() -> None:
    manifest = build_manifest()
    desc = manifest.routes["ZERODHA___STK"]

    # Live production writes without `allow_production_write='true'` MUST fail closed
    with pytest.raises(ContractError, match="allow_production_write"):
        ZerodhaLiveRouteDriver(
            manifest=manifest,
            descriptor=desc,
            route_config=_StubRouteConfig(environment="live", write_enabled=True),
        )

    # Local paper ledger marks snapshots `simulated=True`; resting orders stay OPEN until crossed
    with ZerodhaLiveRouteDriver(
        manifest=manifest,
        descriptor=desc,
        route_config=_StubRouteConfig(
            environment="paper",
            write_enabled=True,
            options={"initial_equity_inr": "100000"},
        ),
    ) as paper_drv:
        assert paper_drv.active_backend == "local_paper"
        bal0 = paper_drv.fetch_balances("AB1234")[0]
        assert bal0.venue_extensions["simulated"] is True
        assert bal0.available == Decimal("100000")

        paper_drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:INFY",
                last_price=Decimal("1550.00"),
                bid_price=Decimal("1549.95"),
                ask_price=Decimal("1550.05"),
                observed_at_utc=datetime.now(UTC),
            )
        )

        # Resting BUY LIMIT at 1540.00 (< 1550.05 ask) MUST stay OPEN, NOT auto-filled!
        out1 = paper_drv.send_single_write(
            _driver_grant(paper_drv, intent_id="p-int-1", client_order_id="P-001"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                client_order_id="P-001",
            ),
        )
        assert out1.status == WriteStatus.SENT
        assert out1.order is not None
        assert out1.order.status == OrderLifecycleStatus.OPEN
        assert out1.order.venue_extensions["simulated"] is True
        assert len(paper_drv.fetch_open_orders("AB1234")) == 1

        # Amend to 1545.00
        out2 = paper_drv.send_single_write(
            _driver_grant(paper_drv, intent_id="p-int-2"),
            "amend_order",
            AmendOrderRequest(
                symbol="NSE:INFY",
                client_order_id="P-001",
                new_price=Decimal("1545.00"),
            ),
        )
        assert out2.status == WriteStatus.SENT
        assert out2.order is not None
        assert out2.order.price == Decimal("1545.00")

        # Seed crossing ticker (ask drops to 1544.50 <= 1545.00) -> fills resting order!
        paper_drv.seed_ticker(
            TickerSnapshot(
                route="ZERODHA___STK",
                symbol="NSE:INFY",
                last_price=Decimal("1544.50"),
                bid_price=Decimal("1544.45"),
                ask_price=Decimal("1544.50"),
                observed_at_utc=datetime.now(UTC),
            )
        )
        assert paper_drv.fetch_open_orders("AB1234") == ()
        pos = paper_drv.fetch_positions("AB1234")
        assert len(pos) == 1
        assert pos[0].quantity == Decimal("10")
        assert pos[0].avg_entry_price == Decimal("1544.50")

        # Place & cancel another order
        paper_drv.send_single_write(
            _driver_grant(paper_drv, intent_id="p-int-3", client_order_id="P-002"),
            "place_order",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("5"),
                quantity_unit="shares",
                price=Decimal("1500.00"),
                client_order_id="P-002",
            ),
        )
        out_c = paper_drv.send_single_write(
            _driver_grant(paper_drv, intent_id="p-int-4"),
            "cancel_order",
            CancelOrderRequest(
                symbol="NSE:INFY",
                client_order_id="P-002",
            ),
        )
        assert out_c.status == WriteStatus.SENT
        assert out_c.order is not None
        assert out_c.order.status == OrderLifecycleStatus.CANCELED


def test_l2_bt_api_discovery_and_execution_integration() -> None:
    bt_api_py = pytest.importorskip("bt_api_py")
    from bt_api_py.config import BtApiConfig, RouteConfig
    from bt_api_py.discovery import PluginCatalog

    manifest = build_manifest()
    catalog = PluginCatalog([manifest])
    assert catalog.get_manifest("ZERODHA") == manifest
    assert "ZERODHA___STK" in catalog.list_routes()

    feed = build_mock_feed(environment="paper")
    rc = RouteConfig(
        route="ZERODHA___STK",
        account_id="AB1234",
        environment="paper",
        driver_mode="live",
        write_enabled=True,
    )
    cfg = BtApiConfig(write_enabled=True, routes=(rc,))
    drv = ZerodhaLiveRouteDriver(
        manifest=manifest,
        descriptor=manifest.routes["ZERODHA___STK"],
        route_config=rc,
        feed=feed,
    )
    with bt_api_py.BtApi(cfg, catalog=catalog, drivers={"ZERODHA___STK": drv}) as api:
        caps = api.capabilities("ZERODHA___STK")
        assert caps.supports("place_order") is True
        assert caps.supports("amend_order") is True
        assert caps.supports("kline_history") is True
        assert caps.supports("market_stream") is True
        assert caps.supports("cancel_all") is False

        tk = api.get_ticker("ZERODHA___STK", "NSE:INFY")
        assert tk.last_price == Decimal("1548.5")

        bars = api.get_bars("ZERODHA___STK", "NSE:INFY", "1m", limit=3)
        assert len(bars) == 3

        bals = api.list_balances("ZERODHA___STK").unwrap_verified()
        assert bals[0].available == Decimal("345000.5")

        positions = api.list_account_positions("ZERODHA___STK").unwrap_verified()
        assert len(positions) == 1
        assert positions[0].symbol == "NSE:INFY"

        placed = api.place_order(
            "ZERODHA___STK",
            OrderRequest(
                symbol="NSE:INFY",
                side=OrderSide.BUY,
                order_type=OrderType.LIMIT,
                quantity=Decimal("10"),
                quantity_unit="shares",
                price=Decimal("1540.00"),
                client_order_id="L2-ORD-1",
            ),
        )
        assert placed.status == WriteStatus.SENT
        assert placed.order is not None
        assert placed.order.status == OrderLifecycleStatus.SUBMITTED

        amended = api.amend_order(
            "ZERODHA___STK",
            AmendOrderRequest(
                symbol="NSE:INFY",
                order_id=placed.order.order_id,
                new_price=Decimal("1541.05"),
            ),
        )
        assert amended.status == WriteStatus.SENT
        assert amended.order is not None
        assert amended.order.price == Decimal("1541.05")

        canceled = api.cancel_order(
            "ZERODHA___STK",
            CancelOrderRequest(
                symbol="NSE:INFY",
                order_id=placed.order.order_id,
            ),
        )
        assert canceled.status == WriteStatus.SENT
        assert canceled.order is not None
        assert canceled.order.status == OrderLifecycleStatus.CANCELED
