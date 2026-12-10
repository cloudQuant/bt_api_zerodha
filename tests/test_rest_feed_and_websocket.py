"""Tests for real Kite Connect v3 REST wire requests, rate limits, and binary/JSON WebSocket."""

from __future__ import annotations

import json
from decimal import Decimal
from urllib.parse import parse_qs

import httpx
import pytest
from bt_api_base.contracts.errors import CapabilityNotSupportedError, ContractError
from bt_api_base.contracts.models import (
    OrderBookSnapshot,
    OrderLifecycleStatus,
    OrderSnapshot,
    TickerSnapshot,
)
from bt_api_base.error import UnifiedRateLimitError

from bt_api_zerodha.auth import compute_kite_checksum
from bt_api_zerodha.feeds.request_base import build_default_zerodha_rate_limiter
from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock
from bt_api_zerodha.websocket import (
    KITE_MODE_FULL,
    KITE_MODE_LTP,
    KITE_MODE_QUOTE,
    ZerodhaMarketStream,
    build_kite_ws_binary_frame,
    build_kite_ws_single_packet,
)
from tests.conftest import (
    TEST_API_KEY,
    TEST_API_SECRET,
    build_kite_mock_transport,
    build_mock_feed,
    load_golden_text,
)


def test_real_rest_session_handshake_quotes_gzipped_instruments_candles_and_calculators() -> None:
    captured: list[httpx.Request] = []
    feed = ZerodhaRequestDataStock(
        environment="paper",
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        transport=build_kite_mock_transport(gzip_instruments=True, on_request=captured.append),
    )
    try:
        # 1. Exchange `request_token` -> `POST /session/token` (form-encoded + SHA-256 checksum)
        feed.bind_login_redirect(
            "https://app.local/cb?status=success&request_token=reqTok1234567890abcd"
        )
        sess_resp = feed.generate_session()
        assert sess_resp.get_input_data()["status"] == "success"
        assert feed.has_credentials() is True
        assert feed.user_id == "AB1234"

        tok_req = captured[-1]
        assert tok_req.method == "POST"
        assert tok_req.url.path == "/session/token"
        assert tok_req.headers["Content-Type"] == "application/x-www-form-urlencoded"
        form_parsed = parse_qs(tok_req.content.decode("utf-8"))
        assert form_parsed["checksum"][0] == compute_kite_checksum(
            api_key=TEST_API_KEY,
            token="reqTok1234567890abcd",
            api_secret=TEST_API_SECRET,
        )

        # 2. Batch `GET /quote?i=NSE:INFY&i=NSE:SBIN` (repeated `i` query parameter!)
        q_resp = feed.get_quote(["NSE:INFY", "NSE:SBIN"], mode="full")
        assert q_resp.get_input_data()["status"] == "success"
        q_req = captured[-1]
        assert q_req.url.path == "/quote"
        assert b"i=NSE:INFY&i=NSE:SBIN" in q_req.url.query
        assert q_req.headers["Authorization"].startswith(f"token {TEST_API_KEY}:")

        # 3. Gzipped `GET /instruments` CSV decompression & token auto-registration
        inst_rows = feed.get_instruments()
        assert len(inst_rows) == 6
        assert feed.token_registry.get_token("NFO:NIFTY26DEC24500CE") == 5720578

        # 4. Historical candles `GET /instruments/historical/408065/minute`
        kline_resp = feed.get_kline("NSE:INFY", "1m", count=3)
        kline_resp.init_data()
        bars = kline_resp.get_data()
        assert len(bars) == 3
        assert bars[-1].get_close_price() == pytest.approx(1548.5)
        assert captured[-1].url.path == "/instruments/historical/408065/minute"

        # Legacy fake '1W' / 'week' MUST fail closed
        with pytest.raises(ContractError, match="1W"):
            feed.get_kline("NSE:INFY", "1W", count=5)

        # 5. Margin calculation `POST /margins/orders` uses `application/json`, NOT form-encoded
        mgn_resp = feed.calculate_order_margins(
            [
                {
                    "exchange": "NSE",
                    "tradingsymbol": "INFY",
                    "transaction_type": "BUY",
                    "variety": "regular",
                    "product": "MIS",
                    "order_type": "LIMIT",
                    "quantity": 10,
                    "price": 1540.0,
                }
            ]
        )
        assert mgn_resp.get_input_data()["status"] == "success"
        assert captured[-1].headers["Content-Type"] == "application/json"

        # 6. Unavailable capabilities fail closed
        with pytest.raises(CapabilityNotSupportedError, match="bo"):
            feed.place_order(symbol="NSE:INFY", side="BUY", quantity=1, variety="bo")

        with pytest.raises(CapabilityNotSupportedError, match="cancel_all"):
            feed.cancel_all()

        with pytest.raises(CapabilityNotSupportedError, match="bank account"):
            feed.place_mf_order()

        # 7. Token renewal & logout invalidation
        ren = feed.renew_access_token()
        assert ren.get_input_data()["status"] == "success"
        feed.invalidate_access_token()
        assert feed.has_credentials() is False
    finally:
        feed.disconnect()


def test_official_kite_rate_limiter_quote_1rps_and_historical_3rps() -> None:
    limiter = build_default_zerodha_rate_limiter()
    # Quote endpoint: 1 req/second
    assert limiter.acquire("GET", "/quote?i=NSE:INFY") is True
    assert limiter.acquire("GET", "/quote/ltp?i=NSE:TCS") is False

    # Historical endpoint: 3 req/second
    for _ in range(3):
        assert limiter.acquire("GET", "/instruments/historical/408065/minute") is True
    assert limiter.acquire("GET", "/instruments/historical/408065/minute") is False

    # Feed rejects 2nd immediate quote call via UnifiedRateLimitError
    limited_feed = ZerodhaRequestDataStock(
        environment="paper",
        api_key=TEST_API_KEY,
        access_token="accTokValid9876543210abcdef",
        rate_limiter=build_default_zerodha_rate_limiter(),
        transport=build_kite_mock_transport(),
    )
    try:
        limited_feed.get_quote("NSE:INFY")
        with pytest.raises(UnifiedRateLimitError):
            limited_feed.get_quote("NSE:INFY")
    finally:
        limited_feed.disconnect()


def test_kite_websocket_big_endian_binary_modes_cds_scaling_and_order_postback() -> None:
    feed = build_mock_feed(environment="paper")
    sent_frames: list[str] = []
    stream = ZerodhaMarketStream(
        route="ZERODHA___STK",
        account_id="AB1234",
        wss_url="wss://mock.kite.local",
        credential_binding=feed.credential_binding,
        token_registry=feed.token_registry,
        on_send=sent_frames.append,
    )
    try:
        stream.start()
        assert stream.is_healthy is True

        # Subscribe to `full:NSE:INFY` (408065), `ltp:CDS:USDINR26DECFUT` (316163),
        # and `quote:INDICES:NIFTY 50` (256265)
        acked = stream.subscribe(
            [
                "full:NSE:INFY",
                "ltp:CDS:USDINR26DECFUT",
                "quote:INDICES:NIFTY 50",
            ]
        )
        assert len(acked) == 3
        parsed_sent = [json.loads(m) for m in sent_frames]
        assert parsed_sent[0] == {"a": "subscribe", "v": [408065, 316163, 256265]}
        assert {"a": "mode", "v": ["full", [408065]]} in parsed_sent
        assert {"a": "mode", "v": ["ltp", [316163]]} in parsed_sent
        assert {"a": "mode", "v": ["quote", [256265]]} in parsed_sent

        # 1-byte server heartbeat ping produces zero events
        assert stream.handle_raw_frame(b"\x00") == ()

        # Build multi-packet Big-Endian binary frame containing:
        # - 184B `full` packet for NSE:INFY (408065, paise ÷ 100 -> 1548.50)
        # - 8B `ltp` packet for CDS:USDINR26DECFUT (316163, segment 3 -> ÷ 1e7 -> 84.2525)
        # - 28B index `quote` packet for INDICES:NIFTY 50 (256265, segment 9 -> ÷ 100 -> 24150.25)
        pkt_infy_184 = build_kite_ws_single_packet(
            mode=KITE_MODE_FULL,
            instrument_token=408065,
            ltp_scaled=154850,
            last_qty=25,
            avg_price_scaled=154420,
            volume_traded=3412500,
            open_scaled=153800,
            high_scaled=155200,
            low_scaled=153510,
            close_scaled=153605,
            exchange_ts=1796870000,
            bids=[(154845, 120, 4), (154840, 250, 7)],
            asks=[(154850, 95, 3), (154855, 210, 6)],
        )
        pkt_cds_8 = build_kite_ws_single_packet(
            mode=KITE_MODE_LTP,
            instrument_token=316163,
            ltp_scaled=842525000,  # 84.2525 * 1e7
        )
        pkt_idx_28 = build_kite_ws_single_packet(
            mode=KITE_MODE_QUOTE,
            instrument_token=256265,
            is_index=True,
            ltp_scaled=2415025,
            price_change_scaled=12500,
        )
        multi_frame = build_kite_ws_binary_frame([pkt_infy_184, pkt_cds_8, pkt_idx_28])
        emitted = stream.handle_raw_frame(multi_frame)
        # 184B -> TickerSnapshot + OrderBookSnapshot; 8B -> TickerSnapshot; 28B -> TickerSnapshot
        assert len(emitted) == 4

        infy_tk = emitted[0].payload
        assert isinstance(infy_tk, TickerSnapshot)
        assert emitted[0].coalesceable is True
        assert infy_tk.symbol == "NSE:INFY"
        assert infy_tk.last_price == Decimal("1548.5")
        assert infy_tk.bid_price == Decimal("1548.45")
        assert infy_tk.ask_price == Decimal("1548.5")

        infy_ob = emitted[1].payload
        assert isinstance(infy_ob, OrderBookSnapshot)
        assert infy_ob.bids[0] == (Decimal("1548.45"), Decimal("120"))
        assert infy_ob.asks[0] == (Decimal("1548.5"), Decimal("95"))

        cds_tk = emitted[2].payload
        assert isinstance(cds_tk, TickerSnapshot)
        assert cds_tk.symbol == "CDS:USDINR26DECFUT"
        assert cds_tk.last_price == Decimal("84.2525")

        idx_tk = emitted[3].payload
        assert isinstance(idx_tk, TickerSnapshot)
        assert idx_tk.symbol == "INDICES:NIFTY 50"
        assert idx_tk.last_price == Decimal("24150.25")

        # Text JSON order postback MUST emit non-coalesceable (`coalesceable=False`) OrderSnapshot
        ord_evs = stream.handle_raw_frame(load_golden_text("order_ws_postback.json"))
        assert len(ord_evs) == 1
        assert ord_evs[0].coalesceable is False
        ord_snap = ord_evs[0].payload
        assert isinstance(ord_snap, OrderSnapshot)
        assert ord_snap.order_id == "220303000308932"
        assert ord_snap.status == OrderLifecycleStatus.FILLED
        assert ord_snap.filled_quantity == Decimal("10")

        page = stream.poll_events(after_sequence=0, limit=10)
        assert len(page.events) == 5
        assert page.recovery_required is False
    finally:
        stream.stop()
        feed.disconnect()
