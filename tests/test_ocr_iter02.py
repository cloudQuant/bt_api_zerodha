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
