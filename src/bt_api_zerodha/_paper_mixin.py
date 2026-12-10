"""Explicitly isolated local paper simulation mixin for `ZerodhaLiveRouteDriver`.

IMPORTANT EVIDENCE BOUNDARY:
- This module is ONLY active when `execution_backend == "local_paper"` (`environment == "paper"`).
- Zerodha Kite Connect v3 provides NO official broker-hosted API sandbox/paper server. Every
  snapshot emitted here carries `venue_extensions["execution_backend"] = "local_paper"` and
  `venue_extensions["simulated"] = True` so local paper state is NEVER mistaken for real Kite data.
- Enforces Kite domain invariants identically to `venue_live`: product-bucket isolation
  (`CNC` vs `MIS` vs `NRML`), `LIMIT`/`SL`/`SL-M` trigger activation, `IOC` immediate-or-cancel
  release, tick/lot alignment, duplicate `client_order_id` rejection, partial-fill VWAP settlement,
  and live MTM revaluation.
"""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Callable
from datetime import UTC, datetime
from decimal import Decimal
from typing import Any, Literal

from bt_api_base.contracts.errors import ContractError, UnsupportedQuantityConversionError
from bt_api_base.contracts.models import (
    AmendOrderRequest,
    CancelOrderRequest,
    FillSnapshot,
    InstrumentSpec,
    OrderLifecycleStatus,
    OrderRequest,
    OrderSide,
    OrderSnapshot,
    OrderType,
    PositionSnapshot,
    QuantityUnit,
    TickerSnapshot,
    TimeInForce,
)
from bt_api_base.contracts.plugins import RouteDescriptor
from bt_api_base.contracts.write_safety import (
    NativeOrderIdentity,
    WriteAdmissionGrant,
    WriteOutcome,
    WriteStatus,
)

from bt_api_zerodha.feeds.stock import (
    VALID_KITE_ORDER_VARIETIES,
    VALID_KITE_PRODUCTS,
    VALID_KITE_VALIDITIES,
)
from bt_api_zerodha.normalization import (
    ALLOWED_ZERODHA_QUANTITY_UNITS,
    derive_zerodha_order_tag,
    parse_strict_int,
    resolve_order_quantity_shares,
    to_decimal,
    validate_zerodha_quantity_unit,
)

__all__ = [
    "ACTIVE_PAPER_STATUSES",
    "DEFAULT_PAPER_REF_PRICES_INR",
    "MAX_PAPER_HISTORY_ITEMS",
    "ZerodhaPaperExecutionMixin",
]

MAX_PAPER_HISTORY_ITEMS = 10_000

ACTIVE_PAPER_STATUSES: frozenset[OrderLifecycleStatus] = frozenset(
    {
        OrderLifecycleStatus.SUBMITTED,
        OrderLifecycleStatus.OPEN,
        OrderLifecycleStatus.PARTIALLY_FILLED,
    }
)

DEFAULT_PAPER_REF_PRICES_INR: dict[str, str] = {
    "NSE:INFY": "1548.50",
    "NSE:TCS": "3890.00",
    "NSE:SBIN": "812.40",
    "NSE:RELIANCE": "2950.00",
    "NSE:TATAMOTORS": "920.00",
    "BSE:SBIN": "812.35",
    "NFO:NIFTY26DECFUT": "24150.00",
    "MCX:LEADMINI26DECFUT": "185.00",
    "CDS:USDINR26DECFUT": "84.2525",
}


class ZerodhaPaperExecutionMixin:
    """Deterministic INR local paper ledger strictly isolated from `venue_live`."""

    descriptor: RouteDescriptor
    _lock: Any
    _initial_inr: Decimal
    _paper_balances: dict[str, dict[str, Decimal]]
    _paper_locked_by_oid: dict[str, tuple[str, Decimal]]
    _paper_short_collateral: dict[tuple[str, str, str], Decimal]
    _paper_orders: OrderedDict[str, OrderSnapshot]
    _paper_order_id_by_coid: dict[tuple[str, str], str]
    _paper_fills: list[FillSnapshot]
    _paper_positions: dict[tuple[str, str, str], PositionSnapshot]
    _paper_seq: int
    _tickers: OrderedDict[str, TickerSnapshot]
    canonical_symbol: Callable[[str], str]
    get_instrument_spec: Callable[[str], InstrumentSpec]
    _emit_event: Callable[..., None]

    @staticmethod
    def _normalize_paper_product(raw_product: Any) -> str:
        prod = str(raw_product or "MIS").strip().upper() or "MIS"
        if prod not in VALID_KITE_PRODUCTS:
            raise ContractError(
                f"[ZERODHA] Invalid Kite product {raw_product!r}; "
                f"expected one of {sorted(VALID_KITE_PRODUCTS)}"
            )
        return prod

    def _ensure_paper_account_locked(self, account_id: str) -> dict[str, Decimal]:
        if account_id not in self._paper_balances:
            self._paper_balances[account_id] = {
                "free": self._initial_inr,
                "locked": Decimal("0"),
            }
        return self._paper_balances[account_id]

    def _release_paper_order_lock_locked(self, order_id: str) -> None:
        locked_entry = self._paper_locked_by_oid.pop(order_id, None)
        if locked_entry is None:
            return
        acct_id, locked_amt = locked_entry
        bal = self._ensure_paper_account_locked(acct_id)
        release = min(bal["locked"], locked_amt)
        bal["locked"] -= release
        bal["free"] += release

    def _prune_paper_history_locked(self) -> None:
        while len(self._paper_orders) > MAX_PAPER_HISTORY_ITEMS:
            evict_oid = next(
                (
                    oid
                    for oid, snap in self._paper_orders.items()
                    if snap.status not in ACTIVE_PAPER_STATUSES
                ),
                None,
            )
            if evict_oid is None:
                break
            evicted = self._paper_orders.pop(evict_oid)
            if evicted.client_order_id:
                coid_key = (evicted.account_id, evicted.client_order_id)
                if self._paper_order_id_by_coid.get(coid_key) == evict_oid:
                    self._paper_order_id_by_coid.pop(coid_key, None)

        if len(self._paper_fills) > MAX_PAPER_HISTORY_ITEMS:
            del self._paper_fills[: len(self._paper_fills) - MAX_PAPER_HISTORY_ITEMS]

    def _quantity_to_shares_locked(
        self,
        qty: Decimal,
        quantity_unit: str,
        spec: InstrumentSpec,
    ) -> Decimal:
        lot_size = spec.lot_size if spec.lot_size > Decimal("0") else Decimal("1")
        return (qty * lot_size) if quantity_unit == "lots" else qty

    def _resolve_paper_ref_price_locked(self, canon: str, side: OrderSide) -> Decimal:
        seeded_tk = self._tickers.get(canon)
        if seeded_tk is not None:
            if side == OrderSide.BUY:
                px = seeded_tk.ask_price or seeded_tk.last_price or seeded_tk.bid_price
            else:
                px = seeded_tk.bid_price or seeded_tk.last_price or seeded_tk.ask_price
            if px is not None and px > Decimal("0"):
                return px
        return to_decimal(DEFAULT_PAPER_REF_PRICES_INR.get(canon, "100.00"), "100.00")

    def _free_position_shares_locked(
        self,
        *,
        account_id: str,
        canon: str,
        product: str,
        spec: InstrumentSpec,
        exclude_order_id: str | None = None,
    ) -> tuple[Decimal, Decimal]:
        """Return `(free_long_shares, free_short_shares)` within `(account, symbol, product)`."""
        pos = self._paper_positions.get((account_id, canon, product))
        long_shares = Decimal("0")
        short_shares = Decimal("0")
        if pos is not None and pos.quantity > Decimal("0"):
            pos_shares = self._quantity_to_shares_locked(pos.quantity, pos.quantity_unit, spec)
            if pos.position_side == "SHORT":
                short_shares = pos_shares
            elif pos.position_side == "LONG":
                long_shares = pos_shares

        resting_sell_shares = Decimal("0")
        resting_buy_shares = Decimal("0")
        for oid, ord_snap in self._paper_orders.items():
            if oid == exclude_order_id:
                continue
            ord_prod = str(ord_snap.venue_extensions.get("product") or "MIS").strip().upper()
            if (
                ord_snap.account_id != account_id
                or ord_snap.symbol != canon
                or ord_prod != product
                or ord_snap.status not in ACTIVE_PAPER_STATUSES
            ):
                continue
            rem = max(Decimal("0"), ord_snap.quantity - ord_snap.filled_quantity)
            rem_shares = self._quantity_to_shares_locked(rem, ord_snap.quantity_unit, spec)
            if ord_snap.side == OrderSide.SELL:
                resting_sell_shares += rem_shares
            else:
                resting_buy_shares += rem_shares

        return (
            max(Decimal("0"), long_shares - resting_sell_shares),
            max(Decimal("0"), short_shares - resting_buy_shares),
        )

    def _compute_required_order_margin_locked(
        self,
        *,
        account_id: str,
        canon: str,
        side: OrderSide,
        product: str,
        shares_dec: Decimal,
        ref_price: Decimal,
        spec: InstrumentSpec,
        exclude_order_id: str | None = None,
    ) -> tuple[Decimal | None, tuple[str, str] | None]:
        """Compute `(required_margin_inr, error_code_and_msg)` isolated per Kite product bucket."""
        free_long, free_short = self._free_position_shares_locked(
            account_id=account_id,
            canon=canon,
            product=product,
            spec=spec,
            exclude_order_id=exclude_order_id,
        )
        if side == OrderSide.BUY:
            uncovered_buy = max(Decimal("0"), shares_dec - free_short)
            return (ref_price * uncovered_buy).quantize(Decimal("0.01")), None

        # SELL side: CNC delivery strictly requires settled/free CNC Demat holdings
        if product == "CNC" and shares_dec > free_long:
            return None, (
                "HoldingException",
                f"Insufficient CNC Demat holdings on {canon}: available={free_long} < {shares_dec}",
            )
        uncovered_short = max(Decimal("0"), shares_dec - free_long)
        return (ref_price * uncovered_short).quantize(Decimal("0.01")), None

    def _apply_paper_fill_locked(
        self,
        *,
        order: OrderSnapshot,
        fill_price: Decimal,
        fill_qty: Decimal,
        now_utc: datetime,
    ) -> tuple[OrderSnapshot, FillSnapshot, PositionSnapshot]:
        self._paper_seq += 1
        spec = self.get_instrument_spec(order.symbol)
        product = str(order.venue_extensions.get("product") or "MIS").strip().upper() or "MIS"
        fill_shares = self._quantity_to_shares_locked(fill_qty, order.quantity_unit, spec)

        # 1. Release resting order margin reservation back to `free` before applying settlement
        self._release_paper_order_lock_locked(order.order_id)
        bal = self._ensure_paper_account_locked(order.account_id)

        pos_key = (order.account_id, order.symbol, product)
        existing_pos = self._paper_positions.get(pos_key)
        signed_existing_shares = Decimal("0")
        prev_avg = fill_price
        if existing_pos is not None and existing_pos.quantity > Decimal("0"):
            prev_avg = existing_pos.avg_entry_price or fill_price
            pos_shares = self._quantity_to_shares_locked(
                existing_pos.quantity, existing_pos.quantity_unit, spec
            )
            signed_existing_shares = (
                -pos_shares if existing_pos.position_side == "SHORT" else pos_shares
            )

        if order.side == OrderSide.BUY:
            cover_short = min(fill_shares, max(Decimal("0"), -signed_existing_shares))
            if cover_short > Decimal("0"):
                prev_collat = self._paper_short_collateral.get(pos_key, Decimal("0"))
                short_total = max(Decimal("1"), abs(signed_existing_shares))
                unlock_collat = (
                    prev_collat
                    if cover_short >= abs(signed_existing_shares)
                    else min(
                        prev_collat,
                        (prev_collat * cover_short / short_total).quantize(Decimal("0.01")),
                    )
                )
                actual_unlock = min(bal["locked"], unlock_collat)
                bal["locked"] -= actual_unlock
                bal["free"] += actual_unlock
                rem_collat = max(Decimal("0"), prev_collat - unlock_collat)
                if rem_collat == Decimal("0"):
                    self._paper_short_collateral.pop(pos_key, None)
                else:
                    self._paper_short_collateral[pos_key] = rem_collat
                realized_short_pnl = ((prev_avg - fill_price) * cover_short).quantize(
                    Decimal("0.01")
                )
                bal["free"] += realized_short_pnl

            open_long = fill_shares - cover_short
            if open_long > Decimal("0"):
                long_cost = (fill_price * open_long).quantize(Decimal("0.01"))
                bal["free"] -= long_cost
            delta_shares = fill_shares
        else:
            close_long = min(fill_shares, max(Decimal("0"), signed_existing_shares))
            if close_long > Decimal("0"):
                sale_proceeds = (fill_price * close_long).quantize(Decimal("0.01"))
                bal["free"] += sale_proceeds

            open_short = fill_shares - close_long
            if open_short > Decimal("0"):
                short_collat = (fill_price * open_short).quantize(Decimal("0.01"))
                bal["free"] -= short_collat
                bal["locked"] += short_collat
                self._paper_short_collateral[pos_key] = (
                    self._paper_short_collateral.get(pos_key, Decimal("0")) + short_collat
                )
            delta_shares = -fill_shares

        new_signed_shares = signed_existing_shares + delta_shares

        new_side: Literal["LONG", "SHORT", "NET"]
        if new_signed_shares == Decimal("0"):
            new_side = "NET"
            new_avg = Decimal("0")
        elif (signed_existing_shares >= Decimal("0") and delta_shares > Decimal("0")) or (
            signed_existing_shares <= Decimal("0") and delta_shares < Decimal("0")
        ):
            new_side = "LONG" if new_signed_shares > Decimal("0") else "SHORT"
            total_abs = abs(signed_existing_shares) + abs(delta_shares)
            new_avg = (
                (abs(signed_existing_shares) * prev_avg) + (abs(delta_shares) * fill_price)
            ) / total_abs
        else:
            new_side = "LONG" if new_signed_shares > Decimal("0") else "SHORT"
            new_avg = (
                prev_avg
                if (signed_existing_shares * new_signed_shares) > Decimal("0")
                else fill_price
            )

        unrl_at_fill = Decimal("0")
        if new_signed_shares > Decimal("0"):
            unrl_at_fill = ((fill_price - new_avg) * abs(new_signed_shares)).quantize(
                Decimal("0.01")
            )
        elif new_signed_shares < Decimal("0"):
            unrl_at_fill = ((new_avg - fill_price) * abs(new_signed_shares)).quantize(
                Decimal("0.01")
            )

        pos_snap = PositionSnapshot(
            route=self.descriptor.route_key,
            account_id=order.account_id,
            symbol=order.symbol,
            position_side=new_side,
            quantity=abs(new_signed_shares),
            quantity_unit="shares",
            avg_entry_price=new_avg if new_signed_shares != Decimal("0") else None,
            mark_price=fill_price,
            unrealized_pnl=unrl_at_fill,
            strategy_id=order.strategy_id,
            observed_at_utc=now_utc,
            venue_extensions={
                "exchange": "ZERODHA",
                "execution_backend": "local_paper",
                "simulated": True,
                "product": product,
            },
        )
        if new_signed_shares == Decimal("0"):
            self._paper_positions.pop(pos_key, None)
            self._paper_short_collateral.pop(pos_key, None)
        else:
            self._paper_positions[pos_key] = pos_snap

        prev_filled = order.filled_quantity
        new_filled = min(order.quantity, prev_filled + fill_qty)
        if (
            prev_filled > Decimal("0")
            and order.avg_fill_price is not None
            and order.avg_fill_price > Decimal("0")
        ):
            vwap_fill_px = (
                (prev_filled * order.avg_fill_price) + (fill_qty * fill_price)
            ) / new_filled
        else:
            vwap_fill_px = fill_price

        is_complete = new_filled >= order.quantity
        new_status = (
            OrderLifecycleStatus.FILLED if is_complete else OrderLifecycleStatus.PARTIALLY_FILLED
        )

        # Re-lock margin for any remaining unfilled portion of a partial execution
        if not is_complete:
            rem_qty = max(Decimal("0"), order.quantity - new_filled)
            rem_shares = self._quantity_to_shares_locked(rem_qty, order.quantity_unit, spec)
            ref_px = order.price or fill_price
            rem_req, _ = self._compute_required_order_margin_locked(
                account_id=order.account_id,
                canon=order.symbol,
                side=order.side,
                product=product,
                shares_dec=rem_shares,
                ref_price=ref_px,
                spec=spec,
                exclude_order_id=order.order_id,
            )
            if rem_req is not None and rem_req > Decimal("0"):
                lock_amt = min(bal["free"], rem_req)
                if lock_amt > Decimal("0"):
                    bal["free"] -= lock_amt
                    bal["locked"] += lock_amt
                    self._paper_locked_by_oid[order.order_id] = (order.account_id, lock_amt)

        filled_order = OrderSnapshot(
            route=order.route,
            account_id=order.account_id,
            symbol=order.symbol,
            order_id=order.order_id,
            client_order_id=order.client_order_id,
            side=order.side,
            order_type=order.order_type,
            status=new_status,
            quantity=order.quantity,
            filled_quantity=new_filled,
            quantity_unit=order.quantity_unit,
            price=order.price,
            avg_fill_price=vwap_fill_px,
            position_effect=order.position_effect,
            strategy_id=order.strategy_id,
            updated_at_utc=now_utc,
            venue_extensions={
                **dict(order.venue_extensions),
                "execution_backend": "local_paper",
                "simulated": True,
            },
        )
        self._paper_orders[filled_order.order_id] = filled_order

        fill_snap = FillSnapshot(
            route=self.descriptor.route_key,
            account_id=order.account_id,
            symbol=order.symbol,
            fill_id=f"PAPER-TRD-{self._paper_seq:08d}",
            order_id=order.order_id,
            client_order_id=order.client_order_id,
            side=order.side,
            price=fill_price,
            quantity=fill_qty,
            quantity_unit=order.quantity_unit,
            fee=Decimal("0"),
            fee_currency="INR",
            strategy_id=order.strategy_id,
            occurred_at_utc=now_utc,
            venue_extensions={
                "exchange": "ZERODHA",
                "execution_backend": "local_paper",
                "simulated": True,
                "product": product,
            },
        )
        self._paper_fills.append(fill_snap)
        self._prune_paper_history_locked()
        return filled_order, fill_snap, pos_snap

    def _revalue_paper_positions_locked(
        self,
        canon_symbol: str,
        ticker: TickerSnapshot,
    ) -> None:
        """Mark open paper positions on `canon_symbol` to market using `ticker`."""
        mark_px = ticker.last_price or ticker.bid_price or ticker.ask_price
        if mark_px is None or mark_px <= Decimal("0"):
            return
        spec = self.get_instrument_spec(canon_symbol)
        for key, pos in list(self._paper_positions.items()):
            if pos.symbol != canon_symbol or pos.quantity <= Decimal("0"):
                continue
            shares = self._quantity_to_shares_locked(pos.quantity, pos.quantity_unit, spec)
            entry = pos.avg_entry_price or mark_px
            if pos.position_side == "SHORT":
                unrl = ((entry - mark_px) * shares).quantize(Decimal("0.01"))
            else:
                unrl = ((mark_px - entry) * shares).quantize(Decimal("0.01"))
            self._paper_positions[key] = PositionSnapshot(
                route=pos.route,
                account_id=pos.account_id,
                symbol=pos.symbol,
                position_side=pos.position_side,
                quantity=pos.quantity,
                quantity_unit=pos.quantity_unit,
                avg_entry_price=pos.avg_entry_price,
                mark_price=mark_px,
                unrealized_pnl=unrl,
                strategy_id=pos.strategy_id,
                observed_at_utc=ticker.observed_at_utc,
                venue_extensions=dict(pos.venue_extensions),
            )

    def _paper_portfolio_valuation_locked(self, account_id: str) -> tuple[Decimal, Decimal]:
        """Return `(total_unrealized_pnl, long_market_value)` across open paper positions."""
        total_unrl = Decimal("0")
        long_mkt_val = Decimal("0")
        for (acct, sym, _prod), pos in self._paper_positions.items():
            if acct != account_id or pos.quantity <= Decimal("0"):
                continue
            total_unrl += pos.unrealized_pnl or Decimal("0")
            if pos.position_side == "LONG":
                spec = self.get_instrument_spec(sym)
                shares = self._quantity_to_shares_locked(pos.quantity, pos.quantity_unit, spec)
                mark = pos.mark_price or pos.avg_entry_price or Decimal("0")
                long_mkt_val += (mark * shares).quantize(Decimal("0.01"))
        return total_unrl, long_mkt_val

    def _try_match_single_paper_order_locked(
        self,
        order: OrderSnapshot,
        ticker: TickerSnapshot,
        *,
        now_utc: datetime,
    ) -> tuple[OrderSnapshot, FillSnapshot | None]:
        """Evaluate stop trigger (`SL`/`SL-M`) and limit crossing against `ticker`."""
        rem_qty = max(Decimal("0"), order.quantity - order.filled_quantity)
        if rem_qty <= Decimal("0"):
            return order, None

        ask_px = ticker.ask_price or ticker.last_price
        bid_px = ticker.bid_price or ticker.last_price
        trig_ref_px = ticker.last_price or (ask_px if order.side == OrderSide.BUY else bid_px)

        if order.order_type in {OrderType.STOP_LIMIT, OrderType.STOP_MARKET}:
            triggered = bool(order.venue_extensions.get("stop_triggered"))
            if not triggered:
                raw_trig = order.venue_extensions.get("trigger_price")
                trig_px = to_decimal(raw_trig, "0")
                if trig_px <= Decimal("0") or trig_ref_px is None:
                    return order, None
                if (order.side == OrderSide.BUY and trig_ref_px >= trig_px) or (
                    order.side == OrderSide.SELL and trig_ref_px <= trig_px
                ):
                    triggered = True
                if not triggered:
                    return order, None
                order = OrderSnapshot(
                    route=order.route,
                    account_id=order.account_id,
                    symbol=order.symbol,
                    order_id=order.order_id,
                    client_order_id=order.client_order_id,
                    side=order.side,
                    order_type=order.order_type,
                    status=order.status,
                    quantity=order.quantity,
                    filled_quantity=order.filled_quantity,
                    quantity_unit=order.quantity_unit,
                    price=order.price,
                    avg_fill_price=order.avg_fill_price,
                    position_effect=order.position_effect,
                    strategy_id=order.strategy_id,
                    updated_at_utc=now_utc,
                    venue_extensions={**dict(order.venue_extensions), "stop_triggered": True},
                )
                self._paper_orders[order.order_id] = order

            if order.order_type == OrderType.STOP_MARKET:
                exec_px = ask_px if order.side == OrderSide.BUY else bid_px
                if exec_px is None or exec_px <= Decimal("0"):
                    return order, None
                f_ord, f_fill, _ = self._apply_paper_fill_locked(
                    order=order,
                    fill_price=exec_px,
                    fill_qty=rem_qty,
                    now_utc=now_utc,
                )
                return f_ord, f_fill

        if order.order_type == OrderType.MARKET:
            exec_px = (
                (ask_px or self._resolve_paper_ref_price_locked(order.symbol, order.side))
                if order.side == OrderSide.BUY
                else (bid_px or self._resolve_paper_ref_price_locked(order.symbol, order.side))
            )
            f_ord, f_fill, _ = self._apply_paper_fill_locked(
                order=order,
                fill_price=exec_px,
                fill_qty=rem_qty,
                now_utc=now_utc,
            )
            return f_ord, f_fill

        if order.price is None:
            return order, None
        if order.side == OrderSide.BUY and ask_px is not None and order.price >= ask_px:
            f_ord, f_fill, _ = self._apply_paper_fill_locked(
                order=order,
                fill_price=min(order.price, ask_px),
                fill_qty=rem_qty,
                now_utc=now_utc,
            )
            return f_ord, f_fill
        if order.side == OrderSide.SELL and bid_px is not None and order.price <= bid_px:
            f_ord, f_fill, _ = self._apply_paper_fill_locked(
                order=order,
                fill_price=max(order.price, bid_px),
                fill_qty=rem_qty,
                now_utc=now_utc,
            )
            return f_ord, f_fill
        return order, None

    def _match_resting_paper_orders_locked(
        self,
        canon_symbol: str,
        ticker: TickerSnapshot,
    ) -> list[tuple[str | None, object]]:
        events: list[tuple[str | None, object]] = []
        now_utc = ticker.observed_at_utc
        for _oid, order in list(self._paper_orders.items()):
            if order.symbol != canon_symbol or order.status not in ACTIVE_PAPER_STATUSES:
                continue
            updated_ord, fill_ev = self._try_match_single_paper_order_locked(
                order, ticker, now_utc=now_utc
            )
            if fill_ev is not None:
                events.append((updated_ord.strategy_id, updated_ord))
                events.append((fill_ev.strategy_id, fill_ev))
        return events

    def _paper_place_order(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        request: OrderRequest,
    ) -> WriteOutcome:
        ext = request.venue_extensions
        if request.post_only or request.order_type == OrderType.POST_ONLY:
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="UNSUPPORTED_ORDER_TYPE",
                error_message="Zerodha Kite Connect v3 does not support post_only orders",
            )

        variety = str(ext.get("variety") or "regular").strip().lower()
        raw_prod = str(ext.get("product") or "MIS").strip().upper()
        if variety == "bo" or raw_prod == "BO":
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message="Bracket Order (BO) was discontinued on Zerodha Kite Connect v3",
            )
        if variety not in VALID_KITE_ORDER_VARIETIES:
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=f"Unsupported Kite order variety {variety!r}",
            )

        try:
            product = self._normalize_paper_product(raw_prod)
            validate_zerodha_quantity_unit(self.descriptor.route_key, request)
            canon = self.canonical_symbol(request.symbol)
            spec = self.get_instrument_spec(canon)
            shares_int = resolve_order_quantity_shares(request, spec)
            coid = request.client_order_id or native_id.client_order_id
            explicit_tag = str(ext.get("tag")).strip() if ext.get("tag") is not None else None
            tag_str = derive_zerodha_order_tag(coid, explicit_tag=explicit_tag)
            validity = (
                str(ext.get("validity")).strip().upper()
                if ext.get("validity") is not None and str(ext.get("validity")).strip()
                else ("IOC" if request.time_in_force == TimeInForce.IOC else "DAY")
            )
            if validity not in VALID_KITE_VALIDITIES:
                raise ContractError(f"[ZERODHA] Invalid Kite validity {validity!r}")
            if validity == "TTL":
                if ext.get("validity_ttl") is None:
                    raise ContractError(
                        "[ZERODHA] validity='TTL' requires positive integer validity_ttl"
                    )
                parse_strict_int(ext["validity_ttl"], field_name="validity_ttl", min_value=1)

            ext_trig: Decimal | None = None
            if ext.get("trigger_price") is not None:
                ext_trig = to_decimal(ext["trigger_price"], default=None)
                if ext_trig <= Decimal("0"):
                    raise ContractError(
                        f"[ZERODHA] trigger_price must be > 0, got {ext['trigger_price']!r}"
                    )
            if request.stop_price is not None and request.stop_price <= Decimal("0"):
                raise ContractError(f"[ZERODHA] stop_price must be > 0, got {request.stop_price!r}")
            trig_px = request.stop_price if request.stop_price is not None else ext_trig
        except (UnsupportedQuantityConversionError, ContractError) as exc:
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=str(exc),
            )

        if request.order_type in {OrderType.LIMIT, OrderType.STOP_LIMIT} and (
            request.price is None or request.price <= Decimal("0")
        ):
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=f"Kite {request.order_type.value} order requires price > 0",
            )
        if request.order_type in {OrderType.STOP_LIMIT, OrderType.STOP_MARKET} and (
            trig_px is None or trig_px <= Decimal("0")
        ):
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=(
                    f"Kite {request.order_type.value} order requires stop_price/trigger_price > 0"
                ),
            )
        if request.price is not None and (request.price % spec.tick_size) != Decimal("0"):
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=f"Price {request.price} not aligned to tick_size {spec.tick_size}",
            )
        if trig_px is not None and (trig_px % spec.tick_size) != Decimal("0"):
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=(
                    f"Trigger price {trig_px} not aligned to tick_size {spec.tick_size}"
                ),
            )

        with self._lock:
            if (native_id.account_id, coid) in self._paper_order_id_by_coid:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="DUPLICATE_CLIENT_ORDER_ID",
                    error_message=(
                        f"Duplicate client_order_id {coid!r} on account {native_id.account_id!r}"
                    ),
                )

            bal = self._ensure_paper_account_locked(native_id.account_id)
            eff_qty = Decimal(shares_int) if request.quantity_unit != "lots" else request.quantity
            shares_dec = Decimal(shares_int)
            ref_px = (
                request.price
                if request.price is not None
                else (trig_px or self._resolve_paper_ref_price_locked(canon, request.side))
            )
            required, hold_err = self._compute_required_order_margin_locked(
                account_id=native_id.account_id,
                canon=canon,
                side=request.side,
                product=product,
                shares_dec=shares_dec,
                ref_price=ref_px,
                spec=spec,
            )
            if hold_err is not None:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code=hold_err[0],
                    error_message=hold_err[1],
                )
            req_margin = required if required is not None else Decimal("0")
            if bal["free"] < req_margin:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="MarginException",
                    error_message=(
                        f"Insufficient paper INR margin: free={bal['free']} < {req_margin}"
                    ),
                )

            self._paper_seq += 1
            oid = f"PAPER-{self._paper_seq:08d}"
            now_utc = datetime.now(UTC)
            if req_margin > Decimal("0"):
                bal["free"] -= req_margin
                bal["locked"] += req_margin
                self._paper_locked_by_oid[oid] = (native_id.account_id, req_margin)

            snap_ext: dict[str, Any] = {
                "exchange": "ZERODHA",
                "execution_backend": "local_paper",
                "simulated": True,
                "tag": tag_str,
                "variety": variety,
                "product": product,
                "validity": validity,
            }
            if trig_px is not None:
                snap_ext["trigger_price"] = str(trig_px)
                snap_ext["stop_triggered"] = False

            snap = OrderSnapshot(
                route=self.descriptor.route_key,
                account_id=native_id.account_id,
                symbol=canon,
                order_id=oid,
                client_order_id=coid,
                side=request.side,
                order_type=request.order_type,
                status=OrderLifecycleStatus.OPEN,
                quantity=eff_qty,
                filled_quantity=Decimal("0"),
                quantity_unit=request.quantity_unit,
                price=request.price,
                avg_fill_price=None,
                position_effect=request.position_effect,
                strategy_id=request.strategy_id,
                updated_at_utc=now_utc,
                venue_extensions=snap_ext,
            )
            self._paper_orders[oid] = snap
            self._paper_order_id_by_coid[(native_id.account_id, coid)] = oid

            seeded_tk = self._tickers.get(canon)
            fill_ev: FillSnapshot | None = None
            if request.order_type == OrderType.MARKET:
                mkt_px = ref_px
                if seeded_tk is not None:
                    cand_px = (
                        (seeded_tk.ask_price or seeded_tk.last_price)
                        if request.side == OrderSide.BUY
                        else (seeded_tk.bid_price or seeded_tk.last_price)
                    )
                    if cand_px is not None and cand_px > Decimal("0"):
                        mkt_px = cand_px
                snap, fill_ev, _ = self._apply_paper_fill_locked(
                    order=snap,
                    fill_price=mkt_px,
                    fill_qty=eff_qty,
                    now_utc=now_utc,
                )
            elif seeded_tk is not None:
                snap, fill_ev = self._try_match_single_paper_order_locked(
                    snap, seeded_tk, now_utc=now_utc
                )

            # IOC (Immediate-Or-Cancel): any unfilled remaining portion is canceled immediately
            if validity == "IOC" and snap.status in ACTIVE_PAPER_STATUSES:
                self._release_paper_order_lock_locked(snap.order_id)
                snap = OrderSnapshot(
                    route=snap.route,
                    account_id=snap.account_id,
                    symbol=snap.symbol,
                    order_id=snap.order_id,
                    client_order_id=snap.client_order_id,
                    side=snap.side,
                    order_type=snap.order_type,
                    status=OrderLifecycleStatus.CANCELED,
                    quantity=snap.quantity,
                    filled_quantity=snap.filled_quantity,
                    quantity_unit=snap.quantity_unit,
                    price=snap.price,
                    avg_fill_price=snap.avg_fill_price,
                    position_effect=snap.position_effect,
                    strategy_id=snap.strategy_id,
                    updated_at_utc=now_utc,
                    venue_extensions=dict(snap.venue_extensions),
                )
                self._paper_orders[snap.order_id] = snap
            self._prune_paper_history_locked()

        if fill_ev is not None:
            self._emit_event(
                strategy_scope=fill_ev.strategy_id, payload=fill_ev, allow_coalesce=False
            )
        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.descriptor.route_key,
            native_identity=native_id,
            order=snap,
        )

    def _paper_amend_order(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        request: AmendOrderRequest,
    ) -> WriteOutcome:
        fill_ev: FillSnapshot | None = None
        with self._lock:
            oid = request.order_id or (
                self._paper_order_id_by_coid.get(
                    (native_id.account_id, request.client_order_id or "")
                )
            )
            existing = self._paper_orders.get(oid or "")
            if existing is None or existing.account_id != native_id.account_id:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="OrderException",
                    error_message="Target paper order not found for modify_order",
                )
            if request.symbol and request.symbol.strip():
                try:
                    req_canon = self.canonical_symbol(request.symbol)
                except ContractError as exc:
                    return WriteOutcome(
                        status=WriteStatus.DEFINITE_REJECT,
                        intent_id=grant.intent_id,
                        route=self.descriptor.route_key,
                        native_identity=native_id,
                        error_code="InputException",
                        error_message=str(exc),
                    )
                if req_canon != existing.symbol:
                    return WriteOutcome(
                        status=WriteStatus.DEFINITE_REJECT,
                        intent_id=grant.intent_id,
                        route=self.descriptor.route_key,
                        native_identity=native_id,
                        error_code="ORDER_SYMBOL_MISMATCH",
                        error_message=(
                            f"Amend symbol {req_canon!r} != order symbol {existing.symbol!r}"
                        ),
                    )

            if existing.status not in ACTIVE_PAPER_STATUSES:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="OrderException",
                    error_message=(
                        f"Paper order {existing.order_id} is already {existing.status.value}"
                    ),
                )
            ext = request.venue_extensions
            if (
                request.new_price is None
                and request.new_quantity is None
                and ext.get("new_trigger_price") is None
            ):
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message="modify_order requires new_price and/or new_quantity",
                )

            q_unit: QuantityUnit = (
                request.quantity_unit
                if request.quantity_unit is not None
                else existing.quantity_unit
            )
            if q_unit not in ALLOWED_ZERODHA_QUANTITY_UNITS:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message=f"Unsupported quantity_unit {q_unit!r}",
                )

            spec = self.get_instrument_spec(existing.symbol)
            lot_size = spec.lot_size if spec.lot_size > Decimal("0") else Decimal("1")
            new_px = request.new_price if request.new_price is not None else existing.price
            new_qty = (
                request.new_quantity if request.new_quantity is not None else existing.quantity
            )

            new_trig: Decimal | None = None
            if ext.get("new_trigger_price") is not None:
                try:
                    new_trig = to_decimal(ext["new_trigger_price"], default=None)
                    if new_trig <= Decimal("0"):
                        raise ContractError("new_trigger_price must be > 0")
                except ContractError as exc:
                    return WriteOutcome(
                        status=WriteStatus.DEFINITE_REJECT,
                        intent_id=grant.intent_id,
                        route=self.descriptor.route_key,
                        native_identity=native_id,
                        error_code="InputException",
                        error_message=str(exc),
                    )
                if (new_trig % spec.tick_size) != Decimal("0"):
                    return WriteOutcome(
                        status=WriteStatus.DEFINITE_REJECT,
                        intent_id=grant.intent_id,
                        route=self.descriptor.route_key,
                        native_identity=native_id,
                        error_code="InputException",
                        error_message=(
                            f"Amended trigger_price {new_trig} not aligned to {spec.tick_size}"
                        ),
                    )

            if new_qty <= Decimal("0") or new_qty != new_qty.to_integral_value():
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message=f"Amended quantity must be a positive integer, got {new_qty}",
                )
            if q_unit != "lots" and (new_qty % lot_size) != Decimal("0"):
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message=f"Amended quantity {new_qty} not aligned to lot_size {lot_size}",
                )
            if new_qty <= existing.filled_quantity and existing.filled_quantity > Decimal("0"):
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message="Amended quantity must exceed already filled quantity",
                )
            if new_px is not None and (
                new_px <= Decimal("0") or (new_px % spec.tick_size) != Decimal("0")
            ):
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message=(
                        f"Amended price {new_px} must be > 0 and aligned to {spec.tick_size}"
                    ),
                )

            rem_qty = max(Decimal("0"), new_qty - existing.filled_quantity)
            rem_shares = self._quantity_to_shares_locked(rem_qty, q_unit, spec)
            product = str(existing.venue_extensions.get("product") or "MIS").strip().upper()
            ref_px = (
                new_px
                if new_px is not None
                else (
                    new_trig or self._resolve_paper_ref_price_locked(existing.symbol, existing.side)
                )
            )
            required, hold_err = self._compute_required_order_margin_locked(
                account_id=existing.account_id,
                canon=existing.symbol,
                side=existing.side,
                product=product,
                shares_dec=rem_shares,
                ref_price=ref_px,
                spec=spec,
                exclude_order_id=existing.order_id,
            )
            if hold_err is not None:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code=hold_err[0],
                    error_message=hold_err[1],
                )

            # CRITICAL: Check available margin + existing lock BEFORE releasing old lock!
            req_margin = required if required is not None else Decimal("0")
            bal = self._ensure_paper_account_locked(existing.account_id)
            old_locked = self._paper_locked_by_oid.get(existing.order_id, ("", Decimal("0")))[1]
            if (bal["free"] + old_locked) < req_margin:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="MarginException",
                    error_message="Insufficient paper INR margin for amended order",
                )

            if old_locked > Decimal("0"):
                release = min(bal["locked"], old_locked)
                bal["locked"] -= release
                bal["free"] += release
                self._paper_locked_by_oid.pop(existing.order_id, None)
            if req_margin > Decimal("0"):
                bal["free"] -= req_margin
                bal["locked"] += req_margin
                self._paper_locked_by_oid[existing.order_id] = (existing.account_id, req_margin)

            now_utc = datetime.now(UTC)
            updated_ext = dict(existing.venue_extensions)
            if new_trig is not None:
                updated_ext["trigger_price"] = str(new_trig)
                updated_ext["stop_triggered"] = False

            amended = OrderSnapshot(
                route=existing.route,
                account_id=existing.account_id,
                symbol=existing.symbol,
                order_id=existing.order_id,
                client_order_id=existing.client_order_id,
                side=existing.side,
                order_type=existing.order_type,
                status=existing.status,
                quantity=new_qty,
                filled_quantity=existing.filled_quantity,
                quantity_unit=q_unit,
                price=new_px,
                avg_fill_price=existing.avg_fill_price,
                position_effect=existing.position_effect,
                strategy_id=existing.strategy_id,
                updated_at_utc=now_utc,
                venue_extensions=updated_ext,
            )
            self._paper_orders[amended.order_id] = amended

            # Immediately evaluate trigger/limit crossing against seeded BBO!
            seeded_tk = self._tickers.get(amended.symbol)
            if seeded_tk is not None:
                amended, fill_ev = self._try_match_single_paper_order_locked(
                    amended, seeded_tk, now_utc=now_utc
                )

        if fill_ev is not None:
            self._emit_event(
                strategy_scope=fill_ev.strategy_id, payload=fill_ev, allow_coalesce=False
            )
        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.descriptor.route_key,
            native_identity=native_id,
            order=amended,
        )

    def _paper_cancel_order(
        self,
        grant: WriteAdmissionGrant,
        native_id: NativeOrderIdentity,
        request: CancelOrderRequest,
    ) -> WriteOutcome:
        with self._lock:
            oid = request.order_id or (
                self._paper_order_id_by_coid.get(
                    (native_id.account_id, request.client_order_id or "")
                )
            )
            existing = self._paper_orders.get(oid or "")
            if existing is None or existing.account_id != native_id.account_id:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="OrderException",
                    error_message="Target paper order not found for cancel_order",
                )
            if request.symbol and request.symbol.strip():
                try:
                    req_canon = self.canonical_symbol(request.symbol)
                except ContractError as exc:
                    return WriteOutcome(
                        status=WriteStatus.DEFINITE_REJECT,
                        intent_id=grant.intent_id,
                        route=self.descriptor.route_key,
                        native_identity=native_id,
                        error_code="InputException",
                        error_message=str(exc),
                    )
                if req_canon != existing.symbol:
                    return WriteOutcome(
                        status=WriteStatus.DEFINITE_REJECT,
                        intent_id=grant.intent_id,
                        route=self.descriptor.route_key,
                        native_identity=native_id,
                        error_code="ORDER_SYMBOL_MISMATCH",
                        error_message=(
                            f"Cancel symbol {req_canon!r} != order symbol {existing.symbol!r}"
                        ),
                    )
            if existing.status == OrderLifecycleStatus.CANCELED:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="OrderException",
                    error_message="Order is already cancelled",
                )
            if existing.status == OrderLifecycleStatus.FILLED:
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="OrderException",
                    error_message="Order is already COMPLETE",
                )

            self._release_paper_order_lock_locked(existing.order_id)
            canceled = OrderSnapshot(
                route=existing.route,
                account_id=existing.account_id,
                symbol=existing.symbol,
                order_id=existing.order_id,
                client_order_id=existing.client_order_id,
                side=existing.side,
                order_type=existing.order_type,
                status=OrderLifecycleStatus.CANCELED,
                quantity=existing.quantity,
                filled_quantity=existing.filled_quantity,
                quantity_unit=existing.quantity_unit,
                price=existing.price,
                avg_fill_price=existing.avg_fill_price,
                position_effect=existing.position_effect,
                strategy_id=existing.strategy_id,
                updated_at_utc=datetime.now(UTC),
                venue_extensions=dict(existing.venue_extensions),
            )
            self._paper_orders[canceled.order_id] = canceled
        return WriteOutcome(
            status=WriteStatus.SENT,
            intent_id=grant.intent_id,
            route=self.descriptor.route_key,
            native_identity=native_id,
            order=canceled,
        )
