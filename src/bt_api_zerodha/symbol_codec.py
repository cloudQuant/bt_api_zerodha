"""Lossless `(venue='ZERODHA', market_type='STK')` `SymbolCodecPort` for Kite Connect v3.

Grounded verbatim in official Kite Connect v3 Market Quotes & Instruments documentation:
- `https://kite.trade/docs/connect/v3/market-quotes/`
  ("For storage, it is recommended to use a combination of exchange and tradingsymbol as the unique
  key, not the numeric instrument token. Exchanges may reuse instrument tokens for different
  derivative instruments after each expiry.")
- `https://github.com/zerodha/pykiteconnect/blob/master/kiteconnect/ticker.py` (`EXCHANGE_MAP`)

Canonical symbol format:
- `<EXCHANGE>:<TRADINGSYMBOL>`, e.g.:
  - `NSE:INFY` (`instrument_token=408065`, `exchange_token=1594`, `(1594 << 8) | 1 == 408065`)
  - `NSE:TCS` (`instrument_token=2953217`, `exchange_token=11536`)
  - `NSE:SBIN` (`instrument_token=779521`, `exchange_token=3045`)
  - `NSE:RELIANCE` (`instrument_token=738561`, `exchange_token=2885`)
  - `NSE:TATAMOTORS` (`instrument_token=884737`, `exchange_token=3456`)
  - `BSE:SBIN` (`instrument_token=128028676`, `exchange_token=500112`)
  - `NFO:NIFTY26DECFUT` (`instrument_token=5720322`)
  - `MCX:LEADMINI26DECFUT` (`instrument_token=53496327`)
  - `CDS:USDINR26DECFUT` (`instrument_token=316163`)
"""

from __future__ import annotations

import re
import threading
from collections.abc import Mapping, Sequence
from decimal import Decimal

from bt_api_base.contracts.errors import AmbiguousInstrumentError, ContractError
from bt_api_base.contracts.models import InstrumentId, InstrumentSpec
from bt_api_base.contracts.ports import SymbolCodecPort

from bt_api_zerodha.auth import validate_no_control_chars

# Official `pykiteconnect` `EXCHANGE_MAP` segment IDs (`instrument_token & 0xff`)
KITE_SEGMENT_ID_BY_EXCHANGE: dict[str, int] = {
    "NSE": 1,
    "NFO": 2,
    "CDS": 3,
    "BSE": 4,
    "BFO": 5,
    "BCD": 6,
    "MCX": 7,
    "MCXSX": 8,
    "INDICES": 9,
    "NCO": 12,
}

KITE_EXCHANGE_BY_SEGMENT_ID: dict[int, str] = {
    1: "NSE",
    2: "NFO",
    3: "CDS",
    4: "BSE",
    5: "BFO",
    6: "BCD",
    7: "MCX",
    8: "MCXSX",
    9: "INDICES",
    12: "NCO",
}

VALID_ZERODHA_EXCHANGES: frozenset[str] = frozenset(
    {
        "NSE",
        "BSE",
        "NFO",
        "BFO",
        "CDS",
        "BCD",
        "MCX",
        "NCO",
        "INDICES",
    }
)

_EXCHANGE_ALIASES: dict[str, str] = {
    "NSE_EQ": "NSE",
    "NSE_CM": "NSE",
    "BSE_EQ": "BSE",
    "BSE_CM": "BSE",
    "NFO-FUT": "NFO",
    "NFO-OPT": "NFO",
    "NSE_FO": "NFO",
    "BFO-FUT": "BFO",
    "BFO-OPT": "BFO",
    "BSE_FO": "BFO",
    "CDS-FUT": "CDS",
    "CDS-OPT": "CDS",
    "BSECDS": "BCD",
    "BCD-FUT": "BCD",
    "BCD-OPT": "BCD",
    "MCX-FUT": "MCX",
    "MCX-OPT": "MCX",
    "NSE-INDICES": "INDICES",
    "BSE-INDICES": "INDICES",
}

_TRADINGSYMBOL_RE = re.compile(r"^[A-Z0-9][A-Z0-9&._ -]{0,63}$")

# Baseline instrument catalog grounded verbatim in official Kite Connect v3 documentation examples
_DEFAULT_INSTRUMENTS: tuple[tuple[str, str, int, str, str], ...] = (
    ("NSE", "INFY", 408065, "0.05", "1"),
    ("NSE", "TCS", 2953217, "0.05", "1"),
    ("NSE", "SBIN", 779521, "0.05", "1"),
    ("NSE", "RELIANCE", 738561, "0.05", "1"),
    ("NSE", "TATAMOTORS", 884737, "0.05", "1"),
    ("NSE", "AARON", 263681, "0.05", "1"),
    ("NSE", "ICICIBANK", 1270529, "0.05", "1"),
    ("NSE", "HDFCBANK", 341249, "0.05", "1"),
    ("BSE", "SBIN", 128028676, "0.05", "1"),
    ("BSE", "INFY", 128083204, "0.05", "1"),
    ("NFO", "NIFTY26DECFUT", 5720322, "0.05", "75"),
    ("NFO", "NIFTY26DEC24500CE", 5720578, "0.05", "75"),
    ("MCX", "LEADMINI26DECFUT", 53496327, "0.05", "1000"),
    ("MCX", "SILVER26DECFUT", 645639, "1.00", "1"),
    ("CDS", "USDINR26DECFUT", 316163, "0.0025", "1"),
    ("BCD", "USDINR26DECFUT", 412678, "0.0025", "1"),
    ("INDICES", "NIFTY 50", 256265, "0.05", "1"),
)

__all__ = [
    "InstrumentTokenRegistry",
    "KITE_EXCHANGE_BY_SEGMENT_ID",
    "KITE_SEGMENT_ID_BY_EXCHANGE",
    "VALID_ZERODHA_EXCHANGES",
    "ZerodhaSymbolCodec",
    "build_default_instrument_tokens",
    "build_default_zerodha_specs",
    "compute_instrument_token",
    "exchange_from_instrument_token",
    "normalize_zerodha_exchange",
    "parse_zerodha_symbol",
]


def compute_instrument_token(exchange: str, exchange_token: int) -> int:
    """Compute Kite 32-bit `instrument_token = (exchange_token << 8) | segment_id`."""
    if isinstance(exchange_token, bool) or not isinstance(exchange_token, int):
        raise ContractError(
            f"[ZERODHA] exchange_token must be a positive integer, got {exchange_token!r}"
        )
    norm_exch = normalize_zerodha_exchange(exchange)
    seg_id = KITE_SEGMENT_ID_BY_EXCHANGE.get(norm_exch)
    if seg_id is None or exchange_token <= 0:
        raise ContractError(
            f"[ZERODHA] Cannot compute instrument_token for exchange={exchange!r}, "
            f"exchange_token={exchange_token!r}"
        )
    return (exchange_token << 8) | seg_id


def exchange_from_instrument_token(instrument_token: int) -> str:
    """Extract exchange code from Kite `instrument_token & 0xff` segment byte."""
    if (
        isinstance(instrument_token, bool)
        or not isinstance(instrument_token, int)
        or instrument_token <= 0
    ):
        raise ContractError(f"[ZERODHA] instrument_token must be > 0, got {instrument_token!r}")
    seg = instrument_token & 0xFF
    return KITE_EXCHANGE_BY_SEGMENT_ID.get(seg, "NSE")


def normalize_zerodha_exchange(raw_exchange: str) -> str:
    """Normalize Kite Connect exchange or segment code (e.g. `'NFO-FUT'` -> `'NFO'`)."""
    validate_no_control_chars(str(raw_exchange or ""), field_name="exchange")
    cleaned = str(raw_exchange or "").strip().upper()
    if cleaned == "MF":
        raise ContractError(
            "[ZERODHA] Mutual Fund Coin segment 'MF' is non-exchange-intraday; "
            "ZERODHA___STK supports exchange segments "
            f"{sorted(VALID_ZERODHA_EXCHANGES)}"
        )
    cleaned = _EXCHANGE_ALIASES.get(cleaned, cleaned)
    if cleaned not in VALID_ZERODHA_EXCHANGES:
        raise ContractError(
            f"[ZERODHA] Unsupported Kite exchange {raw_exchange!r}; "
            f"expected one of {sorted(VALID_ZERODHA_EXCHANGES)}"
        )
    return cleaned


def build_default_instrument_tokens() -> dict[str, int]:
    """Return canonical `<EXCHANGE>:<TRADINGSYMBOL>` -> `instrument_token` baseline map."""
    return {f"{exch}:{tsym}": tok for exch, tsym, tok, _tick, _lot in _DEFAULT_INSTRUMENTS}


class InstrumentTokenRegistry:
    """Thread-safe bidirectional `<EXCHANGE>:<TRADINGSYMBOL>` <-> `instrument_token` index."""

    def __init__(self, initial: Mapping[str, int] | None = None) -> None:
        self._lock = threading.RLock()
        self._token_by_symbol: dict[str, int] = {}
        self._symbol_by_token: dict[int, str] = {}
        seed = initial if initial is not None else build_default_instrument_tokens()
        for sym, tok in seed.items():
            self.register(sym, tok)

    def register(self, canonical_symbol: str, instrument_token: int) -> None:
        if isinstance(instrument_token, bool) or not isinstance(instrument_token, int):
            raise ContractError(
                f"[ZERODHA] instrument_token must be an integer, got {instrument_token!r}"
            )
        exch, tsym = parse_zerodha_symbol(canonical_symbol)
        canon = f"{exch}:{tsym}"
        tok = instrument_token
        if tok <= 0:
            raise ContractError(f"[ZERODHA] instrument_token must be > 0, got {instrument_token!r}")
        with self._lock:
            old_tok = self._token_by_symbol.get(canon)
            if (
                old_tok is not None
                and old_tok != tok
                and self._symbol_by_token.get(old_tok) == canon
            ):
                self._symbol_by_token.pop(old_tok, None)
            old_sym = self._symbol_by_token.get(tok)
            if (
                old_sym is not None
                and old_sym != canon
                and self._token_by_symbol.get(old_sym) == tok
            ):
                self._token_by_symbol.pop(old_sym, None)
            self._token_by_symbol[canon] = tok
            self._symbol_by_token[tok] = canon

    def get_token(self, canonical_symbol: str) -> int | None:
        exch, tsym = parse_zerodha_symbol(canonical_symbol)
        with self._lock:
            return self._token_by_symbol.get(f"{exch}:{tsym}")

    def get_symbol(self, instrument_token: int) -> str | None:
        if isinstance(instrument_token, bool) or not isinstance(instrument_token, int):
            raise ContractError(
                f"[ZERODHA] instrument_token must be an integer, got {instrument_token!r}"
            )
        with self._lock:
            return self._symbol_by_token.get(instrument_token)

    def snapshot_symbol_to_token(self) -> dict[str, int]:
        with self._lock:
            return dict(self._token_by_symbol)


def parse_zerodha_symbol(
    symbol: str,
    *,
    token_registry: InstrumentTokenRegistry | None = None,
) -> tuple[str, str]:
    """Parse `<EXCHANGE>:<TRADINGSYMBOL>` (or registered token) into `(exchange, tradingsymbol)`.

    Bare ticker symbols without an `<EXCHANGE>:` prefix (e.g. `'INFY'`, `'SBIN'`) raise
    `AmbiguousInstrumentError` because the same `tradingsymbol` lists simultaneously on `NSE` and
    `BSE` with distinct orderbooks, ISIN settlements, and `instrument_token` values!
    """
    raw = str(symbol or "")
    validate_no_control_chars(raw, field_name="symbol")
    stripped = raw.strip().upper()
    if not stripped:
        raise AmbiguousInstrumentError("ZERODHA", raw, candidates=0)

    if stripped.isdigit() and token_registry is not None:
        mapped = token_registry.get_symbol(int(stripped))
        if mapped is not None and ":" in mapped:
            lhs, rhs = mapped.split(":", 1)
            return lhs, rhs

    if ":" not in stripped:
        raise AmbiguousInstrumentError("ZERODHA", raw, candidates=0)

    exch_raw, tsym_raw = stripped.split(":", 1)
    exch_clean = exch_raw.strip()
    tsym_clean = tsym_raw.strip()
    if exch_clean == "MF":
        normalize_zerodha_exchange(exch_clean)
    try:
        exch = normalize_zerodha_exchange(exch_clean)
    except ContractError as exc:
        raise AmbiguousInstrumentError("ZERODHA", raw, candidates=0) from exc

    if tsym_clean.isdigit():
        if token_registry is not None:
            mapped = token_registry.get_symbol(int(tsym_clean))
            if mapped is not None and ":" in mapped:
                m_exch, m_tsym = mapped.split(":", 1)
                if m_exch == exch:
                    return m_exch, m_tsym
        raise AmbiguousInstrumentError("ZERODHA", raw, candidates=0)

    if not tsym_clean or not _TRADINGSYMBOL_RE.match(tsym_clean):
        raise AmbiguousInstrumentError("ZERODHA", raw, candidates=0)

    return exch, tsym_clean


class ZerodhaSymbolCodec(SymbolCodecPort):
    """Lossless two-key `(venue='ZERODHA', market_type='STK')` symbol codec."""

    def __init__(
        self,
        market_type: str = "STK",
        *,
        token_registry: InstrumentTokenRegistry | None = None,
    ) -> None:
        norm_mkt = str(market_type or "").strip().upper()
        if norm_mkt != "STK":
            raise ContractError(
                f"[ZERODHA] ZerodhaSymbolCodec supports market_type='STK', got {market_type!r}"
            )
        self.venue = "ZERODHA"
        self.market_type = norm_mkt
        self._registry = token_registry if token_registry is not None else InstrumentTokenRegistry()

    @property
    def token_registry(self) -> InstrumentTokenRegistry:
        return self._registry

    def to_canonical_symbol(self, native_symbol: str) -> str:
        exch, tsym = parse_zerodha_symbol(native_symbol, token_registry=self._registry)
        return f"{exch}:{tsym}"

    def to_native_symbol(self, canonical_symbol: str) -> str:
        exch, tsym = parse_zerodha_symbol(canonical_symbol, token_registry=self._registry)
        return f"{exch}:{tsym}"

    def to_instrument_id(
        self,
        symbol: str,
        *,
        catalog: Sequence[InstrumentSpec] | None = None,
    ) -> InstrumentId:
        raw = str(symbol or "").strip()
        if not raw:
            raise AmbiguousInstrumentError(self.venue, str(symbol), candidates=0)
        validate_no_control_chars(raw, field_name="symbol")

        try:
            exch, tsym = parse_zerodha_symbol(raw, token_registry=self._registry)
            canon = f"{exch}:{tsym}"
            if catalog:
                for spec in catalog:
                    if (
                        spec.instrument_id.venue == self.venue
                        and spec.instrument_id.market_type == self.market_type
                        and spec.instrument_id.canonical_symbol == canon
                    ):
                        return spec.instrument_id
            tok = self._registry.get_token(canon)
            return InstrumentId(
                venue=self.venue,
                market_type=self.market_type,
                canonical_symbol=canon,
                native_symbol=canon,
                base_ccy=tsym,
                quote_ccy="INR",
                settle_ccy="INR",
                exchange_code=exch,
                conid=tok,
            )
        except AmbiguousInstrumentError:
            if not catalog:
                raise

        upper = raw.upper()
        matches: list[InstrumentId] = []
        for spec in catalog or ():
            iid = spec.instrument_id
            if iid.venue != self.venue or iid.market_type != self.market_type:
                continue
            if (
                iid.canonical_symbol.upper() == upper
                or (iid.base_ccy or "").upper() == upper
                or (iid.conid is not None and str(iid.conid) == upper)
            ):
                matches.append(iid)
        if len(matches) == 1:
            return matches[0]
        raise AmbiguousInstrumentError(self.venue, raw, candidates=len(matches))


def build_default_zerodha_specs(market_type: str = "STK") -> dict[str, InstrumentSpec]:
    """Return baseline `InstrumentSpec` entries grounded in official Kite Connect v3 docs."""
    norm_mkt = market_type.strip().upper()
    specs: dict[str, InstrumentSpec] = {}
    for exch, tsym, tok, tick, lot in _DEFAULT_INSTRUMENTS:
        canon = f"{exch}:{tsym}"
        lot_dec = Decimal(lot)
        specs[canon] = InstrumentSpec(
            instrument_id=InstrumentId(
                venue="ZERODHA",
                market_type=norm_mkt,
                canonical_symbol=canon,
                native_symbol=canon,
                base_ccy=tsym,
                quote_ccy="INR",
                settle_ccy="INR",
                exchange_code=exch,
                conid=tok,
            ),
            native_quantity_unit="shares",
            tick_size=Decimal(tick),
            lot_size=lot_dec,
            min_qty=lot_dec,
            contract_multiplier=Decimal("1"),
        )
    return specs
