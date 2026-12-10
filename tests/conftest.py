"""Shared offline mock transport and official Kite Connect v3 golden fixtures."""

from __future__ import annotations

import gzip
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
from bt_api_base.rate_limiter import RateLimiter

from bt_api_zerodha.feeds.stock import ZerodhaRequestDataStock

GOLDEN_DIR = Path(__file__).resolve().parent / "golden"

TEST_API_KEY = "kitekey1234"
TEST_API_SECRET = "kitesecret5678abcd"
TEST_ACCESS_TOKEN = "accTokValid9876543210abcdef"
TEST_REFRESH_TOKEN = "refTokApproved1234567890"
TEST_USER_ID = "AB1234"


def load_golden(filename: str) -> Any:
    return json.loads((GOLDEN_DIR / filename).read_text(encoding="utf-8"))


def load_golden_text(filename: str) -> str:
    return (GOLDEN_DIR / filename).read_text(encoding="utf-8")


def build_kite_mock_transport(
    *,
    gzip_instruments: bool = True,
    on_request: Callable[[httpx.Request], None] | None = None,
) -> httpx.MockTransport:
    """Build a deterministic `httpx.MockTransport` serving official Kite v3 golden payloads."""

    def _handler(request: httpx.Request) -> httpx.Response:
        if on_request is not None:
            on_request(request)

        method = request.method.upper()
        path = request.url.path

        if request.headers.get("X-Kite-Version") != "3":
            return httpx.Response(
                400,
                json={
                    "status": "error",
                    "message": "Missing X-Kite-Version: 3 header",
                    "error_type": "InputException",
                },
            )

        if method == "POST" and path == "/session/token":
            return httpx.Response(200, text=load_golden_text("session_token_success.json"))
        if method == "POST" and path == "/session/refresh_token":
            return httpx.Response(200, text=load_golden_text("session_refresh_success.json"))
        if method == "DELETE" and path == "/session/token":
            return httpx.Response(200, json={"status": "success", "data": True})

        auth_hdr = request.headers.get("Authorization", "")
        if not auth_hdr.startswith("token ") or ":" not in auth_hdr[6:]:
            return httpx.Response(403, json=load_golden("errors.json")["token_expired"])

        if method == "GET" and path == "/user/profile":
            return httpx.Response(200, text=load_golden_text("profile.json"))
        if method == "GET" and path.startswith("/user/margins"):
            margins = load_golden("margins.json")
            if path == "/user/margins/equity":
                return httpx.Response(
                    200, json={"status": "success", "data": margins["data"]["equity"]}
                )
            if path == "/user/margins/commodity":
                return httpx.Response(
                    200, json={"status": "success", "data": margins["data"]["commodity"]}
                )
            return httpx.Response(200, json=margins)

        if method == "GET" and path.startswith("/instruments/historical/"):
            return httpx.Response(200, text=load_golden_text("historical_candles.json"))
        if method == "GET" and path.startswith("/instruments"):
            csv_bytes = load_golden_text("instruments.csv").encode("utf-8")
            body = gzip.compress(csv_bytes) if gzip_instruments else csv_bytes
            return httpx.Response(200, content=body, headers={"Content-Type": "text/csv"})

        if method == "GET" and path == "/quote/ltp":
            return httpx.Response(200, text=load_golden_text("quote_ltp.json"))
        if method == "GET" and path in {"/quote", "/quote/ohlc"}:
            return httpx.Response(200, text=load_golden_text("quote_full.json"))

        if method == "POST" and path.startswith("/orders/"):
            return httpx.Response(200, text=load_golden_text("place_order_success.json"))
        if method == "PUT" and path.startswith("/orders/"):
            return httpx.Response(200, text=load_golden_text("modify_order_success.json"))
        if method == "DELETE" and path.startswith("/orders/"):
            return httpx.Response(200, text=load_golden_text("cancel_order_success.json"))
        if method == "GET" and path == "/orders":
            return httpx.Response(200, text=load_golden_text("orders.json"))
        if method == "GET" and path.endswith("/trades") and path.startswith("/orders/"):
            return httpx.Response(200, text=load_golden_text("trades.json"))
        if method == "GET" and path.startswith("/orders/"):
            oid_seg = path.rsplit("/", 1)[-1]
            hist = load_golden("order_history.json")
            if any(str(r.get("order_id")) == oid_seg for r in hist["data"]):
                return httpx.Response(200, json=hist)
            all_orders = load_golden("orders.json")["data"]
            matched_orders = [r for r in all_orders if str(r.get("order_id")) == oid_seg]
            return httpx.Response(200, json={"status": "success", "data": matched_orders})
        if method == "GET" and path == "/trades":
            return httpx.Response(200, text=load_golden_text("trades.json"))

        if method == "GET" and path == "/portfolio/positions":
            return httpx.Response(200, text=load_golden_text("positions.json"))
        if method == "PUT" and path == "/portfolio/positions":
            return httpx.Response(200, json={"status": "success", "data": True})
        if method == "GET" and path == "/portfolio/holdings":
            return httpx.Response(200, text=load_golden_text("holdings.json"))
        if method == "GET" and path == "/portfolio/holdings/auctions":
            return httpx.Response(200, json={"status": "success", "data": []})

        if path.startswith("/gtt/triggers"):
            if method in {"POST", "PUT", "DELETE"}:
                return httpx.Response(
                    200, json={"status": "success", "data": {"trigger_id": 12345}}
                )
            return httpx.Response(200, json={"status": "success", "data": []})

        if method == "POST" and path in {"/margins/orders", "/margins/basket", "/charges/orders"}:
            return httpx.Response(
                200,
                json={"status": "success", "data": [{"type": "equity", "total": 3100.0}]},
            )

        return httpx.Response(
            404,
            json={
                "status": "error",
                "message": f"Unhandled mock path {method} {path}",
                "error_type": "InputException",
            },
        )

    return httpx.MockTransport(_handler)


def build_mock_feed(
    *,
    environment: str = "paper",
    on_request: Callable[[httpx.Request], None] | None = None,
) -> ZerodhaRequestDataStock:
    """Create an authenticated `ZerodhaRequestDataStock` wired to `build_kite_mock_transport`."""
    return ZerodhaRequestDataStock(
        environment=environment,
        api_key=TEST_API_KEY,
        api_secret=TEST_API_SECRET,
        access_token=TEST_ACCESS_TOKEN,
        refresh_token=TEST_REFRESH_TOKEN,
        user_id=TEST_USER_ID,
        rate_limiter=RateLimiter([]),
        transport=build_kite_mock_transport(on_request=on_request),
    )
