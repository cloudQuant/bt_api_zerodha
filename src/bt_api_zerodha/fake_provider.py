"""Explicitly isolated fake/stub provider (`ZerodhaExplicitFakeProvider`) for offline unit tests.

STRICT NON-CONFLATION GUARANTEE:
1. This module is **NEVER** referenced by `manifest.py` or `pyproject.toml`
   `[project.entry-points."bt_api.providers"]`, and **NEVER** contributes a single capability to
   `VenuePluginManifest.routes["ZERODHA___STK"].capabilities`.
2. Every method output explicitly embeds `"is_fake": True` and `"simulated": True`.
3. Passing `environment="live"` or `paper=False` raises `ContractError` immediately so fake data
   can never be silently substituted in a live session.
"""

from __future__ import annotations

from decimal import Decimal
from typing import Any

from bt_api_base.contracts.errors import ContractError

from bt_api_zerodha.symbol_codec import parse_zerodha_symbol

__all__ = ["ZerodhaExplicitFakeProvider"]


class ZerodhaExplicitFakeProvider:
    """Opt-in offline fake fixture provider strictly segregated from `VenuePluginManifest`."""

    IS_FAKE_PROVIDER: bool = True

    def __init__(
        self,
        *,
        environment: str = "paper",
        paper: bool = True,
        initial_cash_inr: Decimal = Decimal("250000.00"),
    ) -> None:
        if not paper or str(environment).strip().lower() != "paper":
            raise ContractError(
                "[ZERODHA] ZerodhaExplicitFakeProvider is forbidden outside paper/test mode"
            )
        self.environment = "paper"
        self.cash_inr = initial_cash_inr
        self._quotes: dict[str, Decimal] = {
            "NSE:INFY": Decimal("1548.50"),
            "NSE:TCS": Decimal("3890.00"),
        }

    def get_quote(self, symbol: str) -> dict[str, Any]:
        exch, tsym = parse_zerodha_symbol(symbol)
        canon = f"{exch}:{tsym}"
        px = self._quotes.get(canon, Decimal("100.00"))
        return {
            "symbol": canon,
            "price": str(px),
            "provider": "zerodha_explicit_fake",
            "is_fake": True,
            "simulated": True,
        }

    def get_balance(self) -> dict[str, Any]:
        return {
            "currency": "INR",
            "cash": str(self.cash_inr),
            "equity": str(self.cash_inr),
            "provider": "zerodha_explicit_fake",
            "is_fake": True,
            "simulated": True,
        }
