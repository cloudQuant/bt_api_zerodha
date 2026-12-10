"""Official Zerodha Kite Connect v3 WebSocket Streaming engine (`MarketStreamPort`).

Grounded verbatim in official Kite Connect v3 WebSocket documentation & `zerodha/pykiteconnect`:
- `https://kite.trade/docs/connect/v3/websocket/`
- `https://github.com/zerodha/pykiteconnect/blob/master/kiteconnect/ticker.py`

Protocol specification implemented byte-for-byte:
1. **Endpoint & Auth**:
   - `wss://ws.kite.trade?api_key=xxx&access_token=xxxx`
   - Up to 3,000 instruments per WebSocket connection (`MAX_KITE_WS_INSTRUMENTS = 3000`);
     up to 3 WebSocket connections per `api_key`.
   - Enforces `ssl.CERT_REQUIRED` + `check_hostname=True` (`TLSv1_2+`) on live `wss://`.
2. **Outbound JSON Requests**:
   - Subscribe: `{"a": "subscribe", "v": [408065, 779521]}`
   - Unsubscribe: `{"a": "unsubscribe", "v": [408065]}`
   - Set Mode: `{"a": "mode", "v": ["full" | "quote" | "ltp", [408065, ...]]}`
3. **Inbound Big-Endian (`>`) Multi-Packet Binary Market Data**:
   - `1 byte` frame: server heartbeat ping (`len(buf) == 1`).
   - Multi-packet frame header:
     - `[0:2]` `>H` (`uint16`): number of packets `N`.
     - For each packet `1..N`: `2 bytes` `>H` packet byte length `B`, followed by `B` packet bytes.
   - Segment & price divisor from `instrument_token` (`>I` at `[0:4]`, `segment = token & 0xff`):
     - `CDS` (`segment == 3`): `÷ 10,000,000` (`1e7`, 4 decimal places)
     - `BCD` / `NCO` (`segment in {6, 12}`): `÷ 10,000` (`1e4`)
     - Other segments (`NSE=1`, `NFO=2`, `BSE=4`, `BFO=5`, `MCX=7`, `INDICES=9`): `÷ 100` (paise)
   - Packet structures (Big-Endian):
     - `8 bytes` (`ltp`): `token:I`, `last_price:i`.
     - `28 bytes` / `32 bytes` (Index `quote` / Index `full`): `token:I`, `last_price:i`, `high:i`,
       `low:i`, `open:i`, `close:i`, `price_change:i`, + optional `exchange_timestamp:I`.
     - `44 bytes` (Tradable `quote`): `token:I`, `last_price:i`, `last_traded_quantity:i`,
       `average_traded_price:i`, `volume_traded:i`, `total_buy_quantity:i`, `total_sell_quantity:i`,
       `open:i`, `high:i`, `low:i`, `close:i`.
     - `184 bytes` (Tradable `full`): `44B` quote + `last_trade_time:I`, `oi:i`, `oi_day_high:i`,
       `oi_day_low:i`, `exchange_timestamp:I` (`[44:64]`), + `120 bytes` Market Depth (`[64:184]`):
       5 Bid entries (`[64:124]`) + 5 Offer/Ask entries (`[124:184]`), each `12 bytes` (`>iiH2x`:
       `quantity:int32`, `price:int32`, `orders:uint16`, `2-byte padding`).
4. **Inbound Text JSON Postbacks & Updates**:
   - `{"type": "order", "data": {...}}` -> Emits strictly non-coalesceable (`coalesceable=False`)
     `OrderSnapshot` event!
   - `{"type": "error", "data": "..."}` -> Records `last_error` and flags `recovery_required=True`.
"""

from __future__ import annotations

import contextlib
import json
import ssl
import struct
import threading
import time
import uuid
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlparse

from bt_api_base.adapter.security import CredentialBinding
from bt_api_base.contracts.envelopes import EventPage, StreamEventEnvelope
from bt_api_base.contracts.errors import ContractError, WriteAdmissionDeniedError
from bt_api_base.contracts.models import OrderBookSnapshot, TickerSnapshot
from bt_api_base.contracts.ports import MarketStreamPort

from bt_api_zerodha.auth import build_kite_ws_url
from bt_api_zerodha.containers import ZerodhaOrderBookData, ZerodhaTickerData
from bt_api_zerodha.environment import LIVE_WS_URL
from bt_api_zerodha.errors import redact_zerodha_sensitive_data
from bt_api_zerodha.symbol_codec import (
    InstrumentTokenRegistry,
    ZerodhaSymbolCodec,
    exchange_from_instrument_token,
    parse_zerodha_symbol,
)

KITE_MODE_LTP = "ltp"
KITE_MODE_QUOTE = "quote"
KITE_MODE_FULL = "full"
MAX_KITE_WS_INSTRUMENTS = 3000
DEFAULT_MAX_WS_FRAME_BYTES = 1_048_576  # 1 MiB pre-decode DoS cap

_CHANNEL_TO_KITE_MODE: dict[str, str] = {
    "ltp": KITE_MODE_LTP,
    "quote": KITE_MODE_QUOTE,
    "ticker": KITE_MODE_QUOTE,
    "full": KITE_MODE_FULL,
    "depth": KITE_MODE_FULL,
    "depth5": KITE_MODE_FULL,
    "orderbook": KITE_MODE_FULL,
}

__all__ = [
    "DEFAULT_MAX_WS_FRAME_BYTES",
    "KITE_MODE_FULL",
    "KITE_MODE_LTP",
    "KITE_MODE_QUOTE",
    "MAX_KITE_WS_INSTRUMENTS",
    "ZerodhaMarketStream",
    "build_kite_ws_binary_frame",
    "build_kite_ws_frames_from_token_modes",
    "build_kite_ws_single_packet",
    "build_kite_ws_subscription_frames",
    "decode_kite_ws_binary_frame",
    "parse_kite_ws_topic",
]


_ALLOWED_WSS_HOSTS: frozenset[str] = frozenset(
    {
        "ws.kite.trade",
        "localhost",
        "127.0.0.1",
        "mock.kite.local",
        "test.kite.local",
    }
)


def _validate_wss_url(url: str, *, allow_custom_host: bool = False) -> str:
    raw_str = str(url if url is not None else "")
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_str):
        raise ContractError("[ZERODHA] WebSocket URL contains illegal control characters")
    clean = raw_str.strip().rstrip("/")
    parsed = urlparse(clean)
    scheme = (parsed.scheme or "").lower()
    host = (parsed.hostname or "").lower()
    if scheme not in {"wss", "ws"} or not host:
        raise ContractError(f"[ZERODHA] Invalid WebSocket URL {url!r}")
    if parsed.username is not None or parsed.password is not None:
        raise ContractError("[ZERODHA] WebSocket URL must not embed userinfo credentials")
    if parsed.query or parsed.fragment:
        raise ContractError("[ZERODHA] Base WebSocket URL must not contain query or fragment")
    if scheme == "ws" and host not in {
        "localhost",
        "127.0.0.1",
        "mock.kite.local",
        "test.kite.local",
    }:
        raise ContractError(
            f"[ZERODHA] Non-TLS ws:// URL is forbidden outside local test hosts: {url!r}"
        )
    if not allow_custom_host and host not in _ALLOWED_WSS_HOSTS:
        raise ContractError(
            f"[ZERODHA] Untrusted Kite WebSocket host {host!r}; allowed hosts are "
            f"{sorted(_ALLOWED_WSS_HOSTS)} (set allow_custom_wss_host=True to override)"
        )
    return clean


def _build_tls_ssl_options() -> dict[str, Any]:
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return {
        "context": ctx,
        "cert_reqs": ssl.CERT_REQUIRED,
        "check_hostname": True,
    }


def _validate_max_frame_bytes(max_frame_bytes: int) -> int:
    if isinstance(max_frame_bytes, bool) or not isinstance(max_frame_bytes, int):
        raise ContractError(
            f"[ZERODHA] max_frame_bytes must be a positive integer, got {max_frame_bytes!r}"
        )
    if max_frame_bytes <= 0:
        raise ContractError(f"[ZERODHA] max_frame_bytes must be > 0, got {max_frame_bytes}")
    return max_frame_bytes


def parse_kite_ws_topic(
    topic: str,
    *,
    token_registry: InstrumentTokenRegistry | None = None,
) -> tuple[str, int, str]:
    """Parse subscription topic into `(kite_mode, instrument_token, canonical_symbol)`.

    Accepted formats:
    - `'full:NSE:INFY'` / `'depth:NSE:INFY'` / `'orderbook:NSE:INFY'` -> `('full', 408065, ...)`
    - `'quote:NSE:INFY'` / `'ticker:NSE:INFY'` / `'NSE:INFY'` -> `('quote', 408065, 'NSE:INFY')`
    - `'ltp:NSE:INFY'` -> `('ltp', 408065, 'NSE:INFY')`
    - `'full:408065'` / `'408065'` -> resolves via `token_registry` (or `<EXCH>:<TOKEN>` fallback)
    """
    if not isinstance(topic, str) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in topic):
        raise ContractError(f"[ZERODHA] Invalid Kite WebSocket topic {topic!r}")
    clean = topic.strip()
    if not clean:
        raise ContractError("[ZERODHA] Kite WebSocket topic must not be empty")

    reg = token_registry if token_registry is not None else InstrumentTokenRegistry()
    if clean.lower() in {"orders", "order", "postbacks"}:
        return ("orders", 0, "ORDERS")

    parts = [p.strip() for p in clean.split(":")]
    if len(parts) == 1 and parts[0].isdigit():
        mode = KITE_MODE_QUOTE
        tok_int = int(parts[0])
        if tok_int <= 0:
            raise ContractError(f"[ZERODHA] Invalid instrument_token in topic {topic!r}")
        sym = reg.get_symbol(tok_int) or f"{exchange_from_instrument_token(tok_int)}:{tok_int}"
        return mode, tok_int, sym

    if len(parts) == 2:
        lhs_lower = parts[0].lower()
        if lhs_lower in _CHANNEL_TO_KITE_MODE and parts[1].isdigit():
            mode = _CHANNEL_TO_KITE_MODE[lhs_lower]
            tok_int = int(parts[1])
            if tok_int <= 0:
                raise ContractError(f"[ZERODHA] Invalid instrument_token in topic {topic!r}")
            sym = reg.get_symbol(tok_int) or f"{exchange_from_instrument_token(tok_int)}:{tok_int}"
            return mode, tok_int, sym
        mode = KITE_MODE_QUOTE
        sym_raw = f"{parts[0]}:{parts[1]}"
    elif len(parts) == 3:
        chan_key = parts[0].lower()
        if chan_key not in _CHANNEL_TO_KITE_MODE:
            raise ContractError(
                f"[ZERODHA] Unsupported Kite WebSocket mode/channel {parts[0]!r}; "
                f"expected one of {sorted(_CHANNEL_TO_KITE_MODE)}"
            )
        mode = _CHANNEL_TO_KITE_MODE[chan_key]
        sym_raw = f"{parts[1]}:{parts[2]}"
    else:
        raise ContractError(
            "[ZERODHA] Expected '<mode>:<EXCHANGE>:<TRADINGSYMBOL>' or '<EXCHANGE>:<SYMBOL>', "
            f"got {topic!r}"
        )

    exch, tsym = parse_zerodha_symbol(sym_raw, token_registry=reg)
    canon = f"{exch}:{tsym}"
    tok = reg.get_token(canon)
    if tok is None:
        raise ContractError(
            f"[ZERODHA] Unknown instrument_token for WebSocket topic {canon!r}; "
            "register instrument_token from /instruments CSV first"
        )
    return mode, tok, canon


def build_kite_ws_frames_from_token_modes(
    token_modes: Mapping[int, str],
) -> list[str]:
    """Build deterministic Kite WS `subscribe` + `mode` frames from `{token: active_mode}` SSoT."""
    if not token_modes:
        return []
    all_tokens: list[int] = []
    by_mode: dict[str, list[int]] = {}
    for raw_tok, raw_mode in token_modes.items():
        if isinstance(raw_tok, bool) or int(raw_tok) <= 0:
            raise ContractError(f"[ZERODHA] Invalid instrument_token {raw_tok!r}")
        tok = int(raw_tok)
        mode = str(raw_mode or "").strip().lower()
        if mode not in {KITE_MODE_LTP, KITE_MODE_QUOTE, KITE_MODE_FULL}:
            raise ContractError(f"[ZERODHA] Invalid Kite WS mode {raw_mode!r} for token {tok}")
        all_tokens.append(tok)
        by_mode.setdefault(mode, []).append(tok)

    frames: list[str] = [json.dumps({"a": "subscribe", "v": all_tokens}, separators=(",", ":"))]
    for mode in (KITE_MODE_LTP, KITE_MODE_QUOTE, KITE_MODE_FULL):
        toks = by_mode.get(mode)
        if toks:
            frames.append(json.dumps({"a": "mode", "v": [mode, toks]}, separators=(",", ":")))
    return frames


def build_kite_ws_subscription_frames(
    topics: Sequence[str],
    *,
    subscribe: bool = True,
    token_registry: InstrumentTokenRegistry | None = None,
) -> list[str]:
    """Build official Kite Connect v3 WS JSON action frames (`subscribe`/`mode`/`unsubscribe`)."""
    reg = token_registry if token_registry is not None else InstrumentTokenRegistry()
    token_modes: dict[int, str] = {}
    for raw in topics:
        mode, tok, _canon = parse_kite_ws_topic(raw, token_registry=reg)
        if mode == "orders" or tok == 0:
            # Order postbacks stream automatically over Kite WebSocket once authenticated
            continue
        token_modes[tok] = mode

    if not token_modes:
        return []
    if not subscribe:
        return [
            json.dumps({"a": "unsubscribe", "v": list(token_modes.keys())}, separators=(",", ":"))
        ]
    return build_kite_ws_frames_from_token_modes(token_modes)


def decode_kite_ws_binary_frame(
    binary_data: bytes | bytearray | memoryview,
    *,
    max_frame_bytes: int = DEFAULT_MAX_WS_FRAME_BYTES,
) -> list[dict[str, Any]]:
    """Decode an official Big-Endian (`>`) Kite Connect v3 multi-packet binary WebSocket frame.

    Returns `[]` for 0–1 byte server heartbeat frames.
    Raises `ContractError` on oversized, truncated, or malformed packet framing.
    """
    cap = _validate_max_frame_bytes(max_frame_bytes)
    raw_len = len(binary_data)
    if raw_len > cap:
        raise ContractError(
            f"[ZERODHA] Kite WS binary frame size {raw_len}B exceeds max_frame_bytes {cap}B"
        )
    buf = bytes(binary_data)
    n = len(buf)
    if n <= 1:
        return []
    if n < 4:
        raise ContractError(f"[ZERODHA] Truncated Kite WS binary frame header: {n} bytes")

    (num_packets,) = struct.unpack_from(">H", buf, 0)
    offset = 2
    decoded_packets: list[dict[str, Any]] = []

    for _ in range(num_packets):
        if offset + 2 > n:
            raise ContractError("[ZERODHA] Truncated Kite WS packet length header")
        (pkt_len,) = struct.unpack_from(">H", buf, offset)
        offset += 2
        if offset + pkt_len > n:
            raise ContractError(
                f"[ZERODHA] Truncated Kite WS packet: declared {pkt_len}B, left {n - offset}B"
            )
        pkt = buf[offset : offset + pkt_len]
        offset += pkt_len
        if pkt_len == 0:
            continue
        decoded_packets.append(_decode_single_kite_packet(pkt))

    if offset != n:
        raise ContractError(
            f"[ZERODHA] Malformed Kite WS binary frame: {n - offset} trailing unparsed bytes"
        )

    return decoded_packets


def _decode_single_kite_packet(pkt: bytes) -> dict[str, Any]:
    plen = len(pkt)
    if plen not in {8, 28, 32, 44, 184}:
        raise ContractError(
            f"[ZERODHA] Unsupported Kite WS packet size {plen}B (expected 8, 28, 32, 44, or 184)"
        )

    (instrument_token,) = struct.unpack_from(">I", pkt, 0)
    segment = instrument_token & 0xFF
    is_index = segment == 9 or plen in {28, 32}

    if plen == 8:
        (ltp_raw,) = struct.unpack_from(">i", pkt, 4)
        return {
            "ws_raw_scaled": True,
            "tradable": not is_index,
            "mode": KITE_MODE_LTP,
            "instrument_token": instrument_token,
            "last_price": ltp_raw,
        }

    if plen in {28, 32}:
        ltp_raw, high_raw, low_raw, open_raw, close_raw, change_raw = struct.unpack_from(
            ">iiiiii", pkt, 4
        )
        out_idx: dict[str, Any] = {
            "ws_raw_scaled": True,
            "tradable": False,
            "mode": KITE_MODE_QUOTE if plen == 28 else KITE_MODE_FULL,
            "instrument_token": instrument_token,
            "last_price": ltp_raw,
            "ohlc": {
                "high": high_raw,
                "low": low_raw,
                "open": open_raw,
                "close": close_raw,
            },
            "price_change": change_raw,
        }
        if plen == 32:
            (exch_ts,) = struct.unpack_from(">I", pkt, 28)
            if exch_ts > 0:
                out_idx["exchange_timestamp"] = exch_ts
        return out_idx

    # 44B (`quote`) or 184B (`full`) tradable packet
    (
        ltp_raw,
        last_qty,
        avg_px_raw,
        vol_traded,
        tot_buy_qty,
        tot_sell_qty,
        open_raw,
        high_raw,
        low_raw,
        close_raw,
    ) = struct.unpack_from(">iiiiiiiiii", pkt, 4)
    out: dict[str, Any] = {
        "ws_raw_scaled": True,
        "tradable": not is_index,
        "mode": KITE_MODE_QUOTE if plen == 44 else KITE_MODE_FULL,
        "instrument_token": instrument_token,
        "last_price": ltp_raw,
        "last_traded_quantity": last_qty,
        "average_traded_price": avg_px_raw,
        "volume_traded": vol_traded,
        "total_buy_quantity": tot_buy_qty,
        "total_sell_quantity": tot_sell_qty,
        "ohlc": {
            "open": open_raw,
            "high": high_raw,
            "low": low_raw,
            "close": close_raw,
        },
    }
    if plen == 44:
        return out

    # 184B `full` mode fields [44:184]
    last_trade_ts, oi_val, oi_high, oi_low, exch_ts = struct.unpack_from(">IiiiI", pkt, 44)
    buys: list[dict[str, int]] = []
    sells: list[dict[str, int]] = []
    # 10 entries * 12 bytes (`>iiH2x`): five [64:124] bids + five [124:184] offers/asks
    for i in range(5):
        b_qty, b_px, b_ords = struct.unpack_from(">iiH", pkt, 64 + i * 12)
        buys.append({"quantity": b_qty, "price": b_px, "orders": b_ords})
    for i in range(5):
        s_qty, s_px, s_ords = struct.unpack_from(">iiH", pkt, 124 + i * 12)
        sells.append({"quantity": s_qty, "price": s_px, "orders": s_ords})

    out.update(
        {
            "last_trade_time": last_trade_ts if last_trade_ts > 0 else None,
            "oi": oi_val,
            "oi_day_high": oi_high,
            "oi_day_low": oi_low,
            "exchange_timestamp": exch_ts if exch_ts > 0 else None,
            "depth": {
                "buy": buys,
                "sell": sells,
            },
        }
    )
    return out


def build_kite_ws_single_packet(
    *,
    mode: str,
    instrument_token: int,
    ltp_scaled: int,
    is_index: bool = False,
    last_qty: int = 1,
    avg_price_scaled: int = 0,
    volume_traded: int = 100,
    total_buy_qty: int = 500,
    total_sell_qty: int = 500,
    open_scaled: int = 0,
    high_scaled: int = 0,
    low_scaled: int = 0,
    close_scaled: int = 0,
    price_change_scaled: int = 0,
    last_trade_ts: int = 0,
    oi: int = 0,
    oi_day_high: int = 0,
    oi_day_low: int = 0,
    exchange_ts: int = 0,
    bids: Sequence[tuple[int, int, int]] = (),
    asks: Sequence[tuple[int, int, int]] = (),
) -> bytes:
    """Encode a single Big-Endian Kite WS packet (8B, 28B, 32B, 44B, or 184B)."""
    norm_mode = mode.strip().lower()
    if norm_mode == KITE_MODE_LTP:
        pkt = struct.pack(">Ii", instrument_token, ltp_scaled)
        assert len(pkt) == 8
        return pkt

    o_val = open_scaled or ltp_scaled
    h_val = high_scaled or ltp_scaled
    l_val = low_scaled or ltp_scaled
    c_val = close_scaled or ltp_scaled

    if is_index:
        base_idx = struct.pack(
            ">Iiiiiii",
            instrument_token,
            ltp_scaled,
            h_val,
            l_val,
            o_val,
            c_val,
            price_change_scaled,
        )
        if norm_mode == KITE_MODE_QUOTE:
            assert len(base_idx) == 28
            return base_idx
        full_idx = base_idx + struct.pack(">I", exchange_ts)
        assert len(full_idx) == 32
        return full_idx

    quote_44 = struct.pack(
        ">Iiiiiiiiiii",
        instrument_token,
        ltp_scaled,
        last_qty,
        avg_price_scaled or ltp_scaled,
        volume_traded,
        total_buy_qty,
        total_sell_qty,
        o_val,
        h_val,
        l_val,
        c_val,
    )
    if norm_mode == KITE_MODE_QUOTE:
        assert len(quote_44) == 44
        return quote_44

    if norm_mode == KITE_MODE_FULL:
        meta_20 = struct.pack(">IiiiI", last_trade_ts, oi, oi_day_high, oi_day_low, exchange_ts)
        depth_chunks: list[bytes] = []
        for i in range(5):
            px, qty, ords = bids[i] if i < len(bids) else (0, 0, 0)
            depth_chunks.append(struct.pack(">iiH2x", qty, px, ords))
        for i in range(5):
            px, qty, ords = asks[i] if i < len(asks) else (0, 0, 0)
            depth_chunks.append(struct.pack(">iiH2x", qty, px, ords))
        full_184 = quote_44 + meta_20 + b"".join(depth_chunks)
        assert len(full_184) == 184
        return full_184

    raise ContractError(f"[ZERODHA] Unsupported Kite WS mode {mode!r}")


def build_kite_ws_binary_frame(packets: Sequence[bytes]) -> bytes:
    """Wrap 1..N single Kite WS packets into an official multi-packet Big-Endian binary frame."""
    chunks: list[bytes] = [struct.pack(">H", len(packets))]
    for pkt in packets:
        chunks.append(struct.pack(">H", len(pkt)))
        chunks.append(pkt)
    return b"".join(chunks)


class ZerodhaMarketStream(MarketStreamPort):
    """L0 `MarketStreamPort` for Zerodha Kite Connect v3 WebSocket (`wss://ws.kite.trade`).

    Handles both Big-Endian binary market packets (`TickerSnapshot` & `OrderBookSnapshot`,
    `coalesceable=True`) and text JSON order postbacks (`{"type": "order", "data": {...}}` ->
    `OrderSnapshot`, strictly `coalesceable=False`) over the same Kite WebSocket connection!
    """

    def __init__(
        self,
        *,
        route: str = "ZERODHA___STK",
        account_id: str = "zerodha-default",
        wss_url: str | None = None,
        credential_binding: CredentialBinding | None = None,
        token_registry: InstrumentTokenRegistry | None = None,
        session_generation: int = 1,
        max_buffer_size: int = 4096,
        max_frame_bytes: int = DEFAULT_MAX_WS_FRAME_BYTES,
        connect_network: bool = False,
        allow_custom_wss_host: bool = False,
        on_send: Callable[[str], None] | None = None,
    ) -> None:
        if (
            isinstance(session_generation, bool)
            or not isinstance(session_generation, int)
            or session_generation < 1
        ):
            raise ContractError(
                f"[ZERODHA] session_generation must be >= 1, got {session_generation!r}"
            )
        self.route = str(route or "ZERODHA___STK").strip().upper()
        self.account_id = account_id
        self.wss_url = _validate_wss_url(
            wss_url or LIVE_WS_URL, allow_custom_host=allow_custom_wss_host
        )
        self._binding = credential_binding
        self._token_registry = (
            token_registry if token_registry is not None else InstrumentTokenRegistry()
        )
        self._codec = ZerodhaSymbolCodec("STK", token_registry=self._token_registry)
        self._session_generation = session_generation
        self._max_buffer_size = max(16, int(max_buffer_size))
        self._max_frame_bytes = _validate_max_frame_bytes(max_frame_bytes)
        self._connect_network = connect_network
        self._on_send = on_send
        self._lock = threading.RLock()
        self._epoch = f"kite-ws-{uuid.uuid4().hex[:12]}"
        self._started = False
        self._recovery_required = False
        self._seq = 0
        self._last_polled_seq = 0
        self._last_heartbeat_mono = time.monotonic()
        self._last_error: str | None = None
        self._subscribed_tokens: dict[int, str] = {}
        self._topics: set[str] = set()
        self._last_order_wire_sig: dict[str, tuple[Any, ...]] = {}
        self._events: deque[StreamEventEnvelope] = deque(maxlen=self._max_buffer_size)
        self._sent_messages: deque[str] = deque(maxlen=256)
        self._ws_conn: Any = None
        self._ws_thread: threading.Thread | None = None
        self._stop_event = threading.Event()

    @property
    def stream_epoch(self) -> str:
        with self._lock:
            return self._epoch

    @property
    def session_generation(self) -> int:
        with self._lock:
            return self._session_generation

    def set_session_generation(self, generation: int) -> None:
        """Synchronize `StreamEventEnvelope.session_generation` after session token refresh."""
        if isinstance(generation, bool) or not isinstance(generation, int) or generation < 1:
            raise ContractError(f"[ZERODHA] session_generation must be >= 1, got {generation!r}")
        with self._lock:
            self._session_generation = generation

    @property
    def is_healthy(self) -> bool:
        with self._lock:
            return bool(self._started and not self._recovery_required)

    @property
    def recovery_required(self) -> bool:
        with self._lock:
            return self._recovery_required

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    @property
    def sent_messages(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._sent_messages)

    @property
    def subscription_count(self) -> int:
        with self._lock:
            return len(self._subscribed_tokens)

    def reconnect_subscription_frames(self) -> tuple[str, ...]:
        """Return authoritative reconnect subscription frames from `_subscribed_tokens` SSoT."""
        with self._lock:
            token_modes_snap = dict(self._subscribed_tokens)
        return tuple(build_kite_ws_frames_from_token_modes(token_modes_snap))

    def mark_reconciled(self) -> None:
        with self._lock:
            self._recovery_required = False
            self._last_polled_seq = self._seq

    def start(self) -> None:
        with self._lock:
            if not self._started:
                self._epoch = f"kite-ws-{uuid.uuid4().hex[:12]}"
                self._seq = 0
                self._last_polled_seq = 0
                self._recovery_required = False
                self._last_error = None
                self._last_order_wire_sig.clear()
                self._events.clear()
                self._stop_event.clear()
                self._started = True
            if self._connect_network and (
                self._ws_thread is None or not self._ws_thread.is_alive()
            ):
                if self._binding is None:
                    raise WriteAdmissionDeniedError(
                        f"[{self.route}] Live Kite WebSocket requires CredentialBinding "
                        "(api_key & access_token)"
                    )
                build_kite_ws_url(self.wss_url, self._binding)
                self._ws_thread = threading.Thread(
                    target=self._network_loop,
                    name="zerodha-kite-ws",
                    daemon=True,
                )
                self._ws_thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._started = False
            conn = self._ws_conn
            self._ws_conn = None
            thread = self._ws_thread
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()
        if thread is not None and thread.is_alive() and thread is not threading.current_thread():
            thread.join(timeout=1.0)
        with self._lock:
            if self._ws_thread is thread and (thread is None or not thread.is_alive()):
                self._ws_thread = None

    def _emit_wire(self, message: str) -> None:
        with self._lock:
            self._sent_messages.append(message)
            conn = self._ws_conn
        if self._on_send is not None:
            self._on_send(message)
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.send(message)

    def _prune_topics_for_token_locked(self, target_tok: int) -> None:
        stale = [
            existing
            for existing in self._topics
            if parse_kite_ws_topic(existing, token_registry=self._token_registry)[1] == target_tok
        ]
        for item in stale:
            self._topics.discard(item)

    def subscribe(
        self,
        topics: Sequence[str],
        *,
        ack_timeout_sec: float = 5.0,
    ) -> tuple[str, ...]:
        del ack_timeout_sec
        cleaned: list[str] = []
        pending_tokens: dict[int, tuple[str, str]] = {}
        has_order_topic = False
        with self._lock:
            for raw in topics:
                mode, tok, canon = parse_kite_ws_topic(raw, token_registry=self._token_registry)
                if tok > 0:
                    pending_tokens[tok] = (mode, canon)
                else:
                    has_order_topic = True
                cleaned.append(raw.strip())

            merged_count = len(set(self._subscribed_tokens) | set(pending_tokens))
            if merged_count > MAX_KITE_WS_INSTRUMENTS:
                raise ContractError(
                    f"[ZERODHA] Kite WebSocket 3000-instrument limit exceeded: "
                    f"{merged_count} > {MAX_KITE_WS_INSTRUMENTS}"
                )
            frames = build_kite_ws_frames_from_token_modes(
                {tok: mode for tok, (mode, _canon) in pending_tokens.items()}
            )
            for tok, (mode, canon) in pending_tokens.items():
                self._subscribed_tokens[tok] = mode
                self._prune_topics_for_token_locked(tok)
                self._topics.add(f"{mode}:{canon}")
            if has_order_topic:
                self._topics.add("orders")

        for frame in frames:
            self._emit_wire(frame)
        return tuple(cleaned)

    def unsubscribe(self, topics: Sequence[str]) -> tuple[str, ...]:
        cleaned: list[str] = []
        removed_tokens: list[int] = []
        with self._lock:
            for raw in topics:
                mode, tok, _canon = parse_kite_ws_topic(raw, token_registry=self._token_registry)
                if tok > 0:
                    self._subscribed_tokens.pop(tok, None)
                    self._prune_topics_for_token_locked(tok)
                    if tok not in removed_tokens:
                        removed_tokens.append(tok)
                elif mode == "orders":
                    self._topics.discard("orders")
                self._topics.discard(raw.strip())
                cleaned.append(raw.strip())
            if not cleaned:
                return ()
            frames = (
                [json.dumps({"a": "unsubscribe", "v": removed_tokens}, separators=(",", ":"))]
                if removed_tokens
                else []
            )
        for frame in frames:
            self._emit_wire(frame)
        return tuple(cleaned)

    def _append_envelope_locked(
        self,
        payload: object,
        *,
        dedup_prefix: str,
        coalesceable: bool,
        strategy_scope: str | None = None,
        occurred_at_utc: datetime,
    ) -> StreamEventEnvelope:
        if self._events.maxlen is not None and len(self._events) >= self._events.maxlen:
            oldest = self._events[0]
            if oldest.sequence > self._last_polled_seq:
                self._recovery_required = True
        self._seq += 1
        dedup_key = f"{dedup_prefix}:{self._epoch}:{self._seq}"
        env = StreamEventEnvelope(
            route=self.route,
            account_id=self.account_id,
            strategy_scope=strategy_scope,
            session_generation=self._session_generation,
            stream_epoch=self._epoch,
            sequence=self._seq,
            dedup_key=dedup_key,
            payload=payload,
            coalesceable=coalesceable,
            occurred_at_utc=occurred_at_utc,
        )
        self._events.append(env)
        return env

    def handle_raw_frame(
        self, raw: str | bytes | bytearray | memoryview
    ) -> tuple[StreamEventEnvelope, ...]:
        """Decode binary multi-packet market frame, 1-byte heartbeat, or JSON text postback."""
        if isinstance(raw, str):
            if len(raw) > self._max_frame_bytes or len(raw.encode("utf-8")) > self._max_frame_bytes:
                raise ContractError(
                    f"[ZERODHA] Kite WS text frame exceeds max_frame_bytes {self._max_frame_bytes}B"
                )
            text = raw.strip()
            if not text:
                return ()
            try:
                obj = json.loads(text)
            except Exception as exc:
                safe_err = redact_zerodha_sensitive_data(str(exc), self._binding)
                raise ContractError(
                    f"[ZERODHA] Malformed Kite WS JSON text frame: {safe_err}"
                ) from None
            if not isinstance(obj, Mapping):
                return ()
            msg_type = str(obj.get("type") or "").strip().lower()
            if msg_type == "error":
                raw_err = str(obj.get("data") or "Kite WebSocket error")
                safe_err = redact_zerodha_sensitive_data(raw_err, self._binding)
                with self._lock:
                    self._last_error = safe_err
                    self._recovery_required = True
                return ()
            if msg_type == "order" and isinstance(obj.get("data"), Mapping):
                from bt_api_zerodha.direct_write_provider import project_zerodha_order_snapshot

                ord_data = obj["data"]
                exch = str(ord_data.get("exchange") or "NSE").strip().upper()
                tsym = str(ord_data.get("tradingsymbol") or "INFY").strip().upper()
                snap = project_zerodha_order_snapshot(
                    ord_data,
                    route=self.route,
                    account_id=self.account_id,
                    codec=self._codec,
                    symbol_fallback=f"{exch}:{tsym}",
                )
                now_utc = snap.updated_at_utc
                wire_sig = (
                    snap.status.value,
                    snap.quantity,
                    snap.filled_quantity,
                    snap.price,
                    snap.avg_fill_price,
                    str(ord_data.get("exchange_update_timestamp") or ""),
                    str(ord_data.get("checksum") or ""),
                    str(ord_data.get("status_message") or ""),
                )
                dedup_prefix = (
                    f"{self.route}:ws_ord:{snap.order_id}:{snap.status.value}:"
                    f"{snap.filled_quantity}:{snap.price}"
                )
                with self._lock:
                    if snap.order_id and self._last_order_wire_sig.get(snap.order_id) == wire_sig:
                        return ()
                    if snap.order_id:
                        if len(self._last_order_wire_sig) >= self._max_buffer_size:
                            oldest_oid = next(iter(self._last_order_wire_sig))
                            self._last_order_wire_sig.pop(oldest_oid, None)
                        self._last_order_wire_sig[snap.order_id] = wire_sig
                    env = self._append_envelope_locked(
                        snap,
                        dedup_prefix=dedup_prefix,
                        coalesceable=False,
                        strategy_scope=snap.strategy_id,
                        occurred_at_utc=now_utc,
                    )
                return (env,)
            return ()

        packets = decode_kite_ws_binary_frame(raw, max_frame_bytes=self._max_frame_bytes)
        if not packets:
            with self._lock:
                self._last_heartbeat_mono = time.monotonic()
            return ()

        emitted: list[StreamEventEnvelope] = []
        for pkt in packets:
            tok = int(pkt["instrument_token"])
            canon = (
                self._token_registry.get_symbol(tok)
                or f"{exchange_from_instrument_token(tok)}:{tok}"
            )
            exch_ts = int(pkt.get("exchange_timestamp") or 0)
            obs_utc = datetime.fromtimestamp(exch_ts, tz=UTC) if exch_ts > 0 else datetime.now(UTC)
            mode = str(pkt["mode"])

            tk_container = ZerodhaTickerData(
                pkt, canon, "STK", True, price_is_ws_scaled=True
            ).init_data()
            tk_container.freeze()
            decs = tk_container.extract_decimals_inr()
            tk_snap = TickerSnapshot(
                route=self.route,
                symbol=canon,
                last_price=decs["last_price"],
                bid_price=decs["bid_price"],
                ask_price=decs["ask_price"],
                bid_size=decs["bid_size"],
                ask_size=decs["ask_size"],
                observed_at_utc=obs_utc,
            )
            with self._lock:
                emitted.append(
                    self._append_envelope_locked(
                        tk_snap,
                        dedup_prefix=(
                            f"{self.route}:ws_tk:{canon}:{mode}:{exch_ts}:{tk_snap.last_price}"
                        ),
                        coalesceable=True,
                        occurred_at_utc=obs_utc,
                    )
                )

            if mode == KITE_MODE_FULL and isinstance(pkt.get("depth"), Mapping):
                ob_container = ZerodhaOrderBookData(
                    pkt, canon, "STK", True, price_is_ws_scaled=True
                ).init_data()
                ob_container.freeze()
                bids, asks = ob_container.extract_decimal_levels()
                if bids or asks:
                    ob_snap = OrderBookSnapshot(
                        route=self.route,
                        symbol=canon,
                        bids=bids,
                        asks=asks,
                        observed_at_utc=obs_utc,
                    )
                    with self._lock:
                        emitted.append(
                            self._append_envelope_locked(
                                ob_snap,
                                dedup_prefix=f"{self.route}:ws_ob:{canon}:{exch_ts}",
                                coalesceable=True,
                                occurred_at_utc=obs_utc,
                            )
                        )

        return tuple(emitted)

    def poll_events(self, *, after_sequence: int = 0, limit: int = 256) -> EventPage:
        if (
            isinstance(after_sequence, bool)
            or not isinstance(after_sequence, int)
            or after_sequence < 0
        ):
            raise ContractError(f"[ZERODHA] after_sequence must be >= 0, got {after_sequence!r}")
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ContractError(f"[ZERODHA] limit must be >= 1, got {limit!r}")

        with self._lock:
            if self._events and after_sequence < (self._events[0].sequence - 1):
                self._recovery_required = True
            candidates = [ev for ev in self._events if ev.sequence > after_sequence]
            page = tuple(candidates[:limit])
            if page:
                self._last_polled_seq = max(self._last_polled_seq, page[-1].sequence)
            has_more = len(candidates) > limit
            next_seq = page[-1].sequence if page else after_sequence
            return EventPage(
                stream_epoch=self._epoch,
                events=page,
                next_after_sequence=next_seq,
                has_more=has_more,
                recovery_required=self._recovery_required,
            )

    def _network_loop(self) -> None:
        try:
            import websocket
        except ImportError:
            with self._lock:
                self._recovery_required = True
            return

        ssl_opts = _build_tls_ssl_options()
        # Official `pykiteconnect/ticker.py` exponential reconnect: min 2s, max 60s
        backoff = 2.0
        while not self._stop_event.is_set():
            try:
                full_ws_url = build_kite_ws_url(self.wss_url, self._binding)
                ws = websocket.create_connection(
                    full_ws_url,
                    timeout=30.0,
                    sslopt=ssl_opts,
                )
                with self._lock:
                    self._ws_conn = ws
                for frame in self.reconnect_subscription_frames():
                    ws.send(frame)
                backoff = 2.0
                while not self._stop_event.is_set():
                    raw = ws.recv()
                    if raw is not None:
                        self.handle_raw_frame(raw)
            except Exception as exc:
                if not self._stop_event.is_set():
                    safe_err = redact_zerodha_sensitive_data(str(exc), self._binding)
                    with self._lock:
                        self._last_error = safe_err
                        self._recovery_required = True
                    if self._stop_event.wait(min(backoff, 60.0)):
                        break
                    backoff = min(backoff * 2.0, 60.0)
            finally:
                with self._lock:
                    conn = self._ws_conn
                    self._ws_conn = None
                if conn is not None:
                    with contextlib.suppress(Exception):
                        conn.close()
