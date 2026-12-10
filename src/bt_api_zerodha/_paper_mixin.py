"""Explicitly isolated local paper simulation mixin for `ZerodhaLiveRouteDriver`.

IMPORTANT EVIDENCE BOUNDARY:
- This module is ONLY active when `execution_backend == "local_paper"` (`environment == "paper"`).
- Zerodha Kite Connect v3 provides NO official broker-hosted API sandbox/paper server. Every
  snapshot emitted here carries `venue_extensions["execution_backend"] = "local_paper"` and
  `venue_extensions["simulated"] = True` so local paper state is NEVER mistaken for real Kite data.
- Unlike the deleted legacy `gateway/adapter.py` and `runtime/feed.py` (which hardcoded
  `INFY=1548.5`/`TCS=3890.0`, `cash=equity=250000`, constant fake bars, empty positions, and
  immediately forced every order to `"filled"`), resting `LIMIT` orders stay
  `OrderLifecycleStatus.OPEN` unless their limit price crosses an explicitly seeded BBO
  (`seed_ticker`), and Kite domain invariants (`tag <= 20` chars, `variety='bo'` rejected, tick/lot
  alignment, `CNC` Demat holding checks, `MIS`/`NRML` margin checks, duplicate `client_order_id`
  rejection, and live MTM revaluation) are enforced identically to `venue_live`.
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
)
from bt_api_base.contracts.plugins import RouteDescriptor
from bt_api_base.contracts.write_safety import (
    NativeOrderIdentity,
    WriteAdmissionGrant,
    WriteOutcome,
    WriteStatus,
)

from bt_api_zerodha.normalization import (
    ALLOWED_ZERODHA_QUANTITY_UNITS,
    derive_zerodha_order_tag,
    resolve_order_quantity_shares,
    to_decimal,
    validate_zerodha_quantity_unit,
)

__all__ = [
    "ACTIVE_PAPER_STATUSES",
    "DEFAULT_PAPER_REF_PRICES_INR",
    "ZerodhaPaperExecutionMixin",
]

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
    _paper_short_collateral: dict[tuple[str, str], Decimal]
    _paper_orders: OrderedDict[str, OrderSnapshot]
    _paper_order_id_by_coid: dict[tuple[str, str], str]
    _paper_fills: list[FillSnapshot]
    _paper_positions: dict[tuple[str, str], PositionSnapshot]
    _paper_seq: int
    _tickers: OrderedDict[str, TickerSnapshot]
    canonical_symbol: Callable[[str], str]
    get_instrument_spec: Callable[[str], InstrumentSpec]
    _emit_event: Callable[..., None]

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
        spec: InstrumentSpec,
        exclude_order_id: str | None = None,
    ) -> tuple[Decimal, Decimal]:
        """Return `(free_long_shares, free_short_shares)` net of resting open opposite orders."""
        pos = self._paper_positions.get((account_id, canon))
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
            if (
                ord_snap.account_id != account_id
                or ord_snap.symbol != canon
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
        """Compute `(required_margin_inr, error_code_and_msg)` for a paper order."""
        free_long, free_short = self._free_position_shares_locked(
            account_id=account_id,
            canon=canon,
            spec=spec,
            exclude_order_id=exclude_order_id,
        )
        if side == OrderSide.BUY:
            uncovered_buy = max(Decimal("0"), shares_dec - free_short)
            return (ref_price * uncovered_buy).quantize(Decimal("0.01")), None

        # SELL side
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
        fill_shares = self._quantity_to_shares_locked(fill_qty, order.quantity_unit, spec)

        # 1. Release resting order margin reservation back to `free` before applying settlement
        self._release_paper_order_lock_locked(order.order_id)
        bal = self._ensure_paper_account_locked(order.account_id)

        pos_key = (order.account_id, order.symbol)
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
                "product": str(order.venue_extensions.get("product") or "MIS"),
            },
        )
        if new_signed_shares == Decimal("0"):
            self._paper_positions.pop(pos_key, None)
            self._paper_short_collateral.pop(pos_key, None)
        else:
            self._paper_positions[pos_key] = pos_snap

        filled_order = OrderSnapshot(
            route=order.route,
            account_id=order.account_id,
            symbol=order.symbol,
            order_id=order.order_id,
            client_order_id=order.client_order_id,
            side=order.side,
            order_type=order.order_type,
            status=OrderLifecycleStatus.FILLED,
            quantity=order.quantity,
            filled_quantity=order.quantity,
            quantity_unit=order.quantity_unit,
            price=order.price,
            avg_fill_price=fill_price,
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
            },
        )
        self._paper_fills.append(fill_snap)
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
        for (acct, sym), pos in self._paper_positions.items():
            if acct != account_id or pos.quantity <= Decimal("0"):
                continue
            total_unrl += pos.unrealized_pnl or Decimal("0")
            if pos.position_side == "LONG":
                spec = self.get_instrument_spec(sym)
                shares = self._quantity_to_shares_locked(pos.quantity, pos.quantity_unit, spec)
                mark = pos.mark_price or pos.avg_entry_price or Decimal("0")
                long_mkt_val += (mark * shares).quantize(Decimal("0.01"))
        return total_unrl, long_mkt_val

    def _match_resting_paper_orders_locked(
        self,
        canon_symbol: str,
        ticker: TickerSnapshot,
    ) -> list[tuple[str | None, object]]:
        events: list[tuple[str | None, object]] = []
        now_utc = ticker.observed_at_utc
        ask_px = ticker.ask_price or ticker.last_price
        bid_px = ticker.bid_price or ticker.last_price
        for _oid, order in list(self._paper_orders.items()):
            if order.symbol != canon_symbol or order.status not in ACTIVE_PAPER_STATUSES:
                continue
            if order.price is None:
                continue
            if order.side == OrderSide.BUY and ask_px is not None and order.price >= ask_px:
                f_ord, f_fill, _pos = self._apply_paper_fill_locked(
                    order=order,
                    fill_price=min(order.price, ask_px),
                    fill_qty=order.quantity,
                    now_utc=now_utc,
                )
                events.append((f_ord.strategy_id, f_ord))
                events.append((f_fill.strategy_id, f_fill))
            elif order.side == OrderSide.SELL and bid_px is not None and order.price <= bid_px:
                f_ord, f_fill, _pos = self._apply_paper_fill_locked(
                    order=order,
                    fill_price=max(order.price, bid_px),
                    fill_qty=order.quantity,
                    now_utc=now_utc,
                )
                events.append((f_ord.strategy_id, f_ord))
                events.append((f_fill.strategy_id, f_fill))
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
        product = str(ext.get("product") or "MIS").strip().upper()
        if variety == "bo" or product == "BO":
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message="Bracket Order (BO) was discontinued on Zerodha Kite Connect v3",
            )

        try:
            validate_zerodha_quantity_unit(self.descriptor.route_key, request)
            canon = self.canonical_symbol(request.symbol)
            spec = self.get_instrument_spec(canon)
            shares_int = resolve_order_quantity_shares(request, spec)
            coid = request.client_order_id or native_id.client_order_id
            explicit_tag = str(ext.get("tag")).strip() if ext.get("tag") is not None else None
            tag_str = derive_zerodha_order_tag(coid, explicit_tag=explicit_tag)
        except (UnsupportedQuantityConversionError, ContractError) as exc:
            return WriteOutcome(
                status=WriteStatus.DEFINITE_REJECT,
                intent_id=grant.intent_id,
                route=self.descriptor.route_key,
                native_identity=native_id,
                error_code="InputException",
                error_message=str(exc),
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
                else self._resolve_paper_ref_price_locked(canon, request.side)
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
                venue_extensions={
                    "exchange": "ZERODHA",
                    "execution_backend": "local_paper",
                    "simulated": True,
                    "tag": tag_str,
                    "variety": variety,
                    "product": product,
                },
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
            elif seeded_tk is not None and request.price is not None:
                ask_px = seeded_tk.ask_price or seeded_tk.last_price
                bid_px = seeded_tk.bid_price or seeded_tk.last_price
                if request.side == OrderSide.BUY and ask_px is not None and request.price >= ask_px:
                    snap, fill_ev, _ = self._apply_paper_fill_locked(
                        order=snap,
                        fill_price=min(request.price, ask_px),
                        fill_qty=eff_qty,
                        now_utc=now_utc,
                    )
                elif (
                    request.side == OrderSide.SELL
                    and bid_px is not None
                    and request.price <= bid_px
                ):
                    snap, fill_ev, _ = self._apply_paper_fill_locked(
                        order=snap,
                        fill_price=max(request.price, bid_px),
                        fill_qty=eff_qty,
                        now_utc=now_utc,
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
            if request.new_price is None and request.new_quantity is None:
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
            if new_px is not None and (new_px % spec.tick_size) != Decimal("0"):
                return WriteOutcome(
                    status=WriteStatus.DEFINITE_REJECT,
                    intent_id=grant.intent_id,
                    route=self.descriptor.route_key,
                    native_identity=native_id,
                    error_code="InputException",
                    error_message=(
                        f"Amended price {new_px} not aligned to tick_size {spec.tick_size}"
                    ),
                )

            new_shares = self._quantity_to_shares_locked(new_qty, q_unit, spec)
            product = str(existing.venue_extensions.get("product") or "MIS").upper()
            ref_px = (
                new_px
                if new_px is not None
                else self._resolve_paper_ref_price_locked(existing.symbol, existing.side)
            )
            required, hold_err = self._compute_required_order_margin_locked(
                account_id=existing.account_id,
                canon=existing.symbol,
                side=existing.side,
                product=product,
                shares_dec=new_shares,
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
                venue_extensions=dict(existing.venue_extensions),
            )
            self._paper_orders[amended.order_id] = amended

            # Immediately match if amended price crosses the seeded BBO!
            seeded_tk = self._tickers.get(amended.symbol)
            am_px = amended.price
            if seeded_tk is not None and am_px is not None:
                ask_px = seeded_tk.ask_price or seeded_tk.last_price
                bid_px = seeded_tk.bid_price or seeded_tk.last_price
                rem_qty = max(Decimal("0"), amended.quantity - amended.filled_quantity)
                if (
                    amended.side == OrderSide.BUY
                    and ask_px is not None
                    and am_px >= ask_px
                    and rem_qty > Decimal("0")
                ):
                    amended, fill_ev, _ = self._apply_paper_fill_locked(
                        order=amended,
                        fill_price=min(am_px, ask_px),
                        fill_qty=rem_qty,
                        now_utc=now_utc,
                    )
                elif (
                    amended.side == OrderSide.SELL
                    and bid_px is not None
                    and am_px <= bid_px
                    and rem_qty > Decimal("0")
                ):
                    amended, fill_ev, _ = self._apply_paper_fill_locked(
                        order=amended,
                        fill_price=max(am_px, bid_px),
                        fill_qty=rem_qty,
                        now_utc=now_utc,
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
