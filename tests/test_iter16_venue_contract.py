"""L1 Venue Contract Suite for `bt_api_zerodha` (`BaseVenueContractSuite` + golden containers)."""

from __future__ import annotations

import ast
import tomllib
from pathlib import Path

import pytest
from bt_api_base.adapter.plugins import resolve_lazy_ref
from bt_api_base.containers.orders.order import OrderStatus
from bt_api_base.error import UnifiedErrorCode
from bt_api_base.testing.contract_suite import BaseVenueContractSuite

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
from bt_api_zerodha.errors import ZerodhaErrorTranslator, classify_zerodha_error
from bt_api_zerodha.manifest import build_manifest
from tests.conftest import load_golden, load_golden_text

REPO_ROOT = Path(__file__).resolve().parents[1]


class TestZerodhaVenueContract(BaseVenueContractSuite):
    manifest_factory = staticmethod(build_manifest)
    expected_venue = "ZERODHA"

    def test_pyproject_single_entrypoint_src_layout_and_python_311(self) -> None:
        pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        project = pyproject["project"]
        assert project["requires-python"] == ">=3.11"
        assert any("bt_api_base>=1.0.0,<2.0.0" in dep for dep in project["dependencies"])

        entry_points = project["entry-points"]
        assert list(entry_points.keys()) == ["bt_api.providers"]
        assert "bt_api.plugins" not in entry_points
        assert entry_points["bt_api.providers"] == {
            "zerodha": "bt_api_zerodha.manifest:build_manifest"
        }

        # Verify legacy top-level fake package is completely removed
        assert not (REPO_ROOT / "bt_api_zerodha").exists()
        assert (REPO_ROOT / "src" / "bt_api_zerodha" / "manifest.py").is_file()

    def test_zero_bt_api_py_reverse_imports_in_src(self) -> None:
        src_root = REPO_ROOT / "src" / "bt_api_zerodha"
        for py_file in src_root.rglob("*.py"):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith("bt_api_py"), (
                            f"Reverse import in {py_file}"
                        )
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith("bt_api_py"), f"Reverse import in {py_file}"

    def test_honest_capability_matrix_and_zero_fake_manifest_references(self) -> None:
        manifest = self.build_manifest()
        assert manifest.credential_slots == (
            "api_key",
            "api_secret",
            "access_token",
            "request_token",
            "refresh_token",
            "public_token",
            "user_id",
        )
        route = manifest.routes["ZERODHA___STK"]
        assert route.route_driver_ref is not None
        assert resolve_lazy_ref(route.route_driver_ref) is not None
        assert route.market_stream_ref is not None
        assert resolve_lazy_ref(route.market_stream_ref) is not None
        assert route.amend_semantics == "amend_atomic"
        assert route.capabilities == frozenset(
            {
                "market_stream",
                "kline_history",
                "account_snapshot",
                "positions_snapshot",
                "orders_snapshot",
                "place_order",
                "cancel_order",
                "amend_order",
            }
        )
        # Kite Connect v3 has NO bulk cancel_all endpoint
        assert "cancel_all" not in route.capabilities
        # Explicit fake provider must NEVER appear in any manifest ref
        manifest_repr = repr(manifest)
        assert "fake_provider" not in manifest_repr
        assert "ZerodhaExplicitFakeProvider" not in manifest_repr

    def test_error_translator_and_ambiguous_write_classification(self) -> None:
        errors = load_golden("errors.json")

        tok_err = ZerodhaErrorTranslator.translate(errors["token_expired"], "ZERODHA")
        assert tok_err is not None
        assert tok_err.code == UnifiedErrorCode.SESSION_EXPIRED

        chk_err = ZerodhaErrorTranslator.translate(errors["invalid_checksum"], "ZERODHA")
        assert chk_err is not None
        assert chk_err.code == UnifiedErrorCode.INVALID_API_KEY

        perm_err = ZerodhaErrorTranslator.translate(
            errors["permission_denied_personal_plan"], "ZERODHA"
        )
        assert perm_err is not None
        assert perm_err.code == UnifiedErrorCode.PERMISSION_DENIED

        sym_err = ZerodhaErrorTranslator.translate(errors["input_invalid_symbol"], "ZERODHA")
        assert sym_err is not None
        assert sym_err.code == UnifiedErrorCode.INVALID_SYMBOL

        mgn_err = ZerodhaErrorTranslator.translate(errors["order_insufficient_margin"], "ZERODHA")
        assert mgn_err is not None
        assert mgn_err.code == UnifiedErrorCode.INSUFFICIENT_MARGIN

        ok_res = ZerodhaErrorTranslator.translate(
            load_golden("place_order_success.json"), "ZERODHA"
        )
        assert ok_res is None

        c_reject = classify_zerodha_error(errors["order_rejected"])
        assert c_reject is not None
        assert c_reject.definite_reject is True
        assert c_reject.execution_unknown is False

        for amb_key in (
            "oms_network_ambiguous",
            "general_server_ambiguous",
            "data_gateway_ambiguous",
        ):
            c_amb = classify_zerodha_error(errors[amb_key])
            assert c_amb is not None
            assert c_amb.execution_unknown is True
            assert c_amb.definite_reject is False

    def test_all_frozen_containers_against_official_golden_samples(self) -> None:
        # 1. REST Full Market Quote Ticker (`/quote?i=NSE:INFY`)
        ticker = ZerodhaTickerData(load_golden_text("quote_full.json"), "NSE:INFY", "STK", False)
        tk_data = self.assert_container_contract(ticker)
        assert tk_data["last_price"] == pytest.approx(1548.5)
        assert tk_data["bid_price"] == pytest.approx(1548.45)
        assert tk_data["ask_price"] == pytest.approx(1548.5)
        assert tk_data["vol_24h"] == pytest.approx(3412500.0)
        assert tk_data["instrument_token"] == 408065

        # 2. LTP Quote (`/quote/ltp?i=NSE:INFY`)
        ltp_ticker = ZerodhaTickerData(load_golden_text("quote_ltp.json"), "NSE:INFY", "STK", False)
        ltp_data = self.assert_container_contract(ltp_ticker)
        assert ltp_data["last_price"] == pytest.approx(1548.5)

        # 3. 5-Level OrderBook (`depth.buy` descending, `depth.sell` ascending)
        book = ZerodhaOrderBookData(load_golden_text("quote_full.json"), "NSE:INFY", "STK", False)
        ob_data = self.assert_container_contract(book)
        assert len(ob_data["bid_price_list"]) == 5
        assert len(ob_data["ask_price_list"]) == 5
        assert ob_data["bid_price_list"][0] == pytest.approx(1548.45)
        assert ob_data["ask_price_list"][0] == pytest.approx(1548.5)

        # 4. Historical Candle (`/instruments/historical/408065/minute`)
        bar = ZerodhaBarData(load_golden_text("historical_candles.json"), "NSE:INFY", "STK", False)
        bar_data = self.assert_container_contract(bar)
        assert bar_data["open_price"] == pytest.approx(1538.0)
        assert bar_data["high_price"] == pytest.approx(1542.5)
        assert bar_data["low_price"] == pytest.approx(1536.2)
        assert bar_data["close_price"] == pytest.approx(1541.0)
        assert bar_data["volume"] == pytest.approx(85400.0)

        # 5. Order (`POST /orders/regular` -> SUBMITTED, NEVER auto-FILLED!)
        place_ord = ZerodhaOrderData(
            load_golden_text("place_order_success.json"), "NSE:INFY", "STK", False
        )
        po_data = self.assert_container_contract(place_ord)
        assert po_data["order_id"] == "220303000308932"
        assert po_data["order_status"] == OrderStatus.SUBMITTED.value

        # 6. Order History (`GET /orders/:id` latest stage `OPEN`) & WS Postback (`COMPLETE`)
        hist_ord = ZerodhaOrderData(
            load_golden_text("order_history.json"),
            "NSE:INFY",
            "STK",
            False,
            target_order_id="220303000308932",
        )
        ho_data = self.assert_container_contract(hist_ord)
        assert ho_data["order_status"] == OrderStatus.ACCEPTED.value
        assert ho_data["client_order_id"] == "ZKTAG001"
        assert ho_data["exchange_order_id"] == "1000000001482421"

        ws_ord = ZerodhaOrderData(
            load_golden_text("order_ws_postback.json"), "NSE:INFY", "STK", False
        )
        ws_data = self.assert_container_contract(ws_ord)
        assert ws_data["order_status"] == OrderStatus.COMPLETED.value
        assert ws_data["executed_qty"] == pytest.approx(10.0)

        # 7. Trades (`GET /trades`)
        trade = ZerodhaTradeData(load_golden_text("trades.json"), "NSE:SBIN", "STK", False)
        tr_data = self.assert_container_contract(trade)
        assert tr_data["trade_id"] == "10000011"
        assert tr_data["trade_price"] == pytest.approx(812.4)
        assert tr_data["trade_volume"] == pytest.approx(5.0)

        # 8. Positions (`/portfolio/positions` `data.net`) & Demat Holdings (`/portfolio/holdings`)
        pos = ZerodhaPositionData(load_golden_text("positions.json"), "NSE:INFY", "STK", False)
        pos_data = self.assert_container_contract(pos)
        assert pos_data["position_side"] == "LONG"
        assert pos_data["position_volume"] == pytest.approx(20.0)
        assert pos_data["avg_price"] == pytest.approx(1540.0)
        assert pos_data["position_unrealized_pnl"] == pytest.approx(170.0)

        hold = ZerodhaPositionData(load_golden_text("holdings.json"), "BSE:SBIN", "STK", False)
        hold_data = self.assert_container_contract(hold)
        assert hold_data["position_volume"] == pytest.approx(16.0)
        assert hold_data["avg_price"] == pytest.approx(780.5)

        # 9. Account & Balance (`GET /user/margins` equity + commodity) & `/instruments` CSV
        acct = ZerodhaAccountData(
            load_golden_text("margins.json"), "INR", "STK", False, account_id="AB1234"
        )
        ac_data = self.assert_container_contract(acct)
        assert ac_data["account_id"] == "AB1234"
        assert ac_data["total_available_margin"] == pytest.approx(345000.5)
        assert ac_data["total_used_margin"] == pytest.approx(29999.5)

        bal = ZerodhaBalanceData(
            load_golden_text("margins.json"),
            "INR",
            "STK",
            False,
            account_id="AB1234",
            segment="equity",
        )
        bal_data = self.assert_container_contract(bal)
        assert bal_data["available_margin"] == pytest.approx(245000.5)
        assert bal_data["cash_balance"] == pytest.approx(250000.0)

        sym = ZerodhaSymbolData(
            load_golden_text("instruments.csv"),
            False,
            target_symbol="NFO:NIFTY26DEC24500CE",
        )
        sym_data = self.assert_container_contract(sym)
        assert sym_data["symbol_name"] == "NFO:NIFTY26DEC24500CE"
        assert sym_data["instrument_token"] == 5720578
        assert sym_data["price_tick"] == pytest.approx(0.05)
        assert sym_data["min_qty"] == pytest.approx(75.0)
        assert sym_data["strike_price"] == pytest.approx(24500.0)
