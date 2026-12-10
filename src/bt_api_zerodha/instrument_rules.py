"""Instrument rules projection from official Kite Connect v3 `GET /instruments` CSV dump.

Grounded verbatim in official Kite Connect v3 Market Quotes & Instruments documentation:
- `https://kite.trade/docs/connect/v3/market-quotes/`
- Official CSV columns (`GET /instruments` & `GET /instruments/:exchange`, gzipped CSV):
  `instrument_token,exchange_token,tradingsymbol,name,last_price,expiry,strike,tick_size,lot_size,instrument_type,segment,exchange`
- Sample official rows:
  `408065,1594,INFY,INFOSYS,0,,,0.05,1,EQ,NSE,NSE`
  `5720322,22345,NIFTY15DECFUT,,78.0,2015-12-31,,0.05,75,FUT,NFO-FUT,NFO`
  `5720578,22346,NIFTY159500CE,,23.0,2015-12-31,9500,0.05,75,CE,NFO-OPT,NFO`
  `645639,2522,SILVER15DECFUT,,7800.0,2015-12-31,,1,1,FUT,MCX,MCX`

Note:
- Unlike WebSocket binary packets (scaled in paise / `1e7`), `/instruments` CSV `tick_size` and
  `strike` values are already formatted in INR Rupees (`0.05`, `9500`).
- Non-tradable index rows (`segment == "INDICES"` or `lot_size <= 0`) are skipped by default unless
  `include_indices=True`.
"""

from __future__ import annotations

import csv
import gzip
import io
import json
from collections.abc import Mapping, Sequence
from decimal import Decimal
from typing import Any, Literal

from bt_api_base.contracts.errors import ContractError
from bt_api_base.contracts.models import InstrumentId, InstrumentSpec

from bt_api_zerodha.normalization import to_decimal
from bt_api_zerodha.symbol_codec import VALID_ZERODHA_EXCHANGES, normalize_zerodha_exchange

DEFAULT_MAX_INSTRUMENTS_CSV_BYTES = 64 * 1024 * 1024  # 64 MiB decompressed cap
_GZIP_READ_CHUNK_BYTES = 65_536

__all__ = [
    "DEFAULT_MAX_INSTRUMENTS_CSV_BYTES",
    "parse_kite_instruments_csv",
    "project_zerodha_instrument_rules",
]


def _decompress_gzip_bounded(raw_gz: bytes, *, max_decompressed_bytes: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw_gz)) as gz_file:
            while True:
                chunk = gz_file.read(_GZIP_READ_CHUNK_BYTES)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_decompressed_bytes:
                    raise ContractError(
                        f"[ZERODHA] Decompressed /instruments CSV exceeds "
                        f"max_decompressed_bytes ({max_decompressed_bytes}B)"
                    )
                chunks.append(chunk)
    except ContractError:
        raise
    except Exception as exc:
        raise ContractError(f"[ZERODHA] Malformed gzipped /instruments CSV payload: {exc}") from exc
    return b"".join(chunks)


def parse_kite_instruments_csv(
    raw_csv: str | bytes,
    *,
    max_decompressed_bytes: int = DEFAULT_MAX_INSTRUMENTS_CSV_BYTES,
) -> list[dict[str, str]]:
    """Decode plain or gzipped Kite `/instruments` CSV bytes/text into row dicts with DoS cap."""
    if (
        isinstance(max_decompressed_bytes, bool)
        or not isinstance(max_decompressed_bytes, int)
        or max_decompressed_bytes <= 0
    ):
        raise ContractError(
            f"[ZERODHA] max_decompressed_bytes must be > 0, got {max_decompressed_bytes!r}"
        )

    if isinstance(raw_csv, bytes):
        if raw_csv[:2] == b"\x1f\x8b":
            data_bytes = _decompress_gzip_bounded(
                raw_csv, max_decompressed_bytes=max_decompressed_bytes
            )
        else:
            if len(raw_csv) > max_decompressed_bytes:
                raise ContractError(
                    f"[ZERODHA] /instruments CSV size {len(raw_csv)}B exceeds "
                    f"max_decompressed_bytes ({max_decompressed_bytes}B)"
                )
            data_bytes = raw_csv
        try:
            text = data_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ContractError(f"[ZERODHA] /instruments CSV is not valid UTF-8: {exc}") from exc
    else:
        if (
            len(raw_csv) > max_decompressed_bytes
            or len(raw_csv.encode("utf-8")) > max_decompressed_bytes
        ):
            raise ContractError(
                f"[ZERODHA] /instruments CSV text exceeds "
                f"max_decompressed_bytes ({max_decompressed_bytes}B)"
            )
        text = raw_csv

    stripped = text.lstrip()
    if not stripped:
        return []
    reader = csv.DictReader(io.StringIO(stripped))
    out: list[dict[str, str]] = []
    for row in reader:
        cleaned = {
            str(k).strip(): (str(v).strip() if v is not None else "")
            for k, v in row.items()
            if k is not None
        }
        if cleaned.get("tradingsymbol") or cleaned.get("instrument_token"):
            out.append(cleaned)
    return out


def _extract_instrument_rows(payload: Any) -> Sequence[Mapping[str, Any]]:
    if isinstance(payload, bytes):
        if payload[:2] == b"\x1f\x8b":
            return parse_kite_instruments_csv(payload)
        data_bytes = payload
        if len(data_bytes) > DEFAULT_MAX_INSTRUMENTS_CSV_BYTES:
            raise ContractError("[ZERODHA] /instruments payload exceeds max_decompressed_bytes")
        text = data_bytes.decode("utf-8")
        return _extract_instrument_rows(text)
    if isinstance(payload, str):
        s = payload.strip()
        if not s:
            return ()
        if s.startswith(("[", "{")):
            return _extract_instrument_rows(json.loads(s))
        return parse_kite_instruments_csv(s)
    if isinstance(payload, list | tuple):
        return [r for r in payload if isinstance(r, Mapping)]
    if isinstance(payload, Mapping):
        data = payload.get("data")
        if isinstance(data, list):
            return [r for r in data if isinstance(r, Mapping)]
        if "tradingsymbol" in payload or "instrument_token" in payload:
            return [payload]
    return ()


def _detect_option_right(instrument_type: str, tradingsymbol: str) -> Literal["C", "P"] | None:
    inst = instrument_type.strip().upper()
    if inst == "CE":
        return "C"
    if inst == "PE":
        return "P"
    sym = tradingsymbol.strip().upper()
    if inst.startswith("OPT"):
        if sym.endswith("CE"):
            return "C"
        if sym.endswith("PE"):
            return "P"
    return None


def project_zerodha_instrument_rules(
    payload: Any,
    *,
    market_type: str = "STK",
    include_indices: bool = False,
) -> tuple[InstrumentSpec, ...]:
    """Project Kite `/instruments` CSV or dict rows into frozen `InstrumentSpec` tuples."""
    norm_mkt = str(market_type or "STK").strip().upper()
    rows = _extract_instrument_rows(payload)
    specs: list[InstrumentSpec] = []

    for row in rows:
        raw_exch = str(row.get("exchange") or row.get("segment") or "").strip().upper()
        if not raw_exch or raw_exch == "MF":
            continue
        if raw_exch not in VALID_ZERODHA_EXCHANGES:
            continue
        exch = normalize_zerodha_exchange(raw_exch)

        seg_str = str(row.get("segment") or "").strip().upper()
        if (exch == "INDICES" or "INDICES" in seg_str) and not include_indices:
            continue

        tsym = str(row.get("tradingsymbol") or "").strip().upper()
        if not tsym:
            continue

        tok_dec = to_decimal(row.get("instrument_token"), "0")
        tok_int = (
            int(tok_dec)
            if (tok_dec > Decimal("0") and tok_dec == tok_dec.to_integral_value())
            else None
        )

        lot_raw = to_decimal(row.get("lot_size"), "1")
        if lot_raw <= Decimal("0"):
            if not include_indices:
                continue
            lot_dec = Decimal("1")
        else:
            lot_dec = lot_raw

        default_tick = Decimal("0.0025") if exch in {"CDS", "BCD"} else Decimal("0.05")
        tick_raw = to_decimal(row.get("tick_size"), "0")
        tick_dec = tick_raw if tick_raw > Decimal("0") else default_tick

        inst_type = str(row.get("instrument_type") or "").strip().upper()
        opt_right = _detect_option_right(inst_type, tsym)
        strike_dec: Decimal | None = None
        if opt_right is not None and row.get("strike") not in (None, "", "0", "0.0", 0):
            st = to_decimal(row.get("strike"), "0")
            if st > Decimal("0"):
                strike_dec = st

        expiry_raw = str(row.get("expiry") or "").strip()
        expiry_val = expiry_raw if expiry_raw and expiry_raw not in {"0", "None"} else None

        canon = f"{exch}:{tsym}"
        iid = InstrumentId(
            venue="ZERODHA",
            market_type=norm_mkt,
            canonical_symbol=canon,
            native_symbol=canon,
            base_ccy=tsym,
            quote_ccy="INR",
            settle_ccy="INR",
            exchange_code=exch,
            conid=tok_int,
            expiry=expiry_val,
            option_right=opt_right,
            strike=strike_dec,
        )
        specs.append(
            InstrumentSpec(
                instrument_id=iid,
                native_quantity_unit="shares",
                tick_size=tick_dec,
                lot_size=lot_dec,
                min_qty=lot_dec,
                contract_multiplier=Decimal("1"),
            )
        )

    return tuple(specs)
