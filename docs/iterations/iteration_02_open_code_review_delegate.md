# Iteration 02: Alibaba Open Code Review Delegate Remediation Plan (`bt_api_zerodha`)

- **Repository**: `bt_api_zerodha` (Branch: `dev` only; `main` frozen at `5ad3a3f`)
- **Audit Baseline**: `4acd8c8` (post-Iteration 01 `BHS-01..BHS-10`, `bt_api_base>=1.0.0,<2.0.0`, Python `>=3.11`)
- **Methodology**: Alibaba Open Code Review (`alibaba/open-code-review`) Delegation Mode — 100% deterministic file-coverage accounting across all 5 OCR rule groups (`Correctness & Boundary Logic`, `Concurrency, Async & Lifecycle Safety`, `Storage, Transaction & Resource Hygiene`, `Security & Trust Boundaries`, `Performance & Maintainability`), followed by strict caller/callee cross-verification and false-positive pruning.
- **Execution Discipline**: Fix one confirmed finding at a time (`OCR-01` .. `OCR-10` in `High -> Medium -> Low` priority order), add deterministic offline regression tests in `tests/test_ocr_iter02.py`, pass `ruff format --check src tests`, `ruff check --no-cache src tests`, strict `mypy --config-file pyproject.toml src/bt_api_zerodha tests`, and `pytest -W error::ResourceWarning tests`, and create one atomic Git commit per fix on `dev`.

---

## 1. Deterministic 100% File-Coverage Accounting

- **`total_files`**: `62` (`15,894` lines across all Git-tracked files)
- **`reviewed_files`**: `61`
- **`skipped_files`**: `1` (`src/bt_api_zerodha/py.typed` — `0`-byte PEP 561 marker verified empty)
- **`coverage_rate`**: **`100.0%`** (`reviewed_files + skipped_files == 61 + 1 == 62 == total_files`)

| Shard | Domain Scope | Files Total | Reviewed | Skipped | Covered Paths |
|---|---|---:|---:|---:|---|
| Shard 1 | Core Auth, Environment, Errors, Exchange Metadata, Instrument Rules, Normalization, Symbol Codec & Frozen Containers | 19 | 18 | 1 (`py.typed`, 0B) | `src/bt_api_zerodha/{__init__.py, auth.py, environment.py, errors.py, exchange_data.py, instrument_rules.py, normalization.py, symbol_codec.py, py.typed}`, `src/bt_api_zerodha/containers/{__init__.py, _helpers.py, accounts.py, bars.py, orderbooks.py, orders.py, positions.py, symbols.py, tickers.py, trades.py}` |
| Shard 2 | REST Transport, Stock Feed, Binary/JSON WebSocket & Explicit Fake Provider | 5 | 5 | 0 | `src/bt_api_zerodha/feeds/{__init__.py, request_base.py, stock.py}`, `src/bt_api_zerodha/{websocket.py, fake_provider.py}` |
| Shard 3 | Single-Attempt DirectWriteProvider, LiveRouteDriver, Local Paper Engine, Manifest & Typed Ports | 5 | 5 | 0 | `src/bt_api_zerodha/{direct_write_provider.py, live_route_driver.py, _paper_mixin.py, manifest.py, typed_ports.py}` |
| Shard 4 | Packaging, CI/Release Workflows, Documentation, Test Suite & Official Golden Payloads | 33 | 33 | 0 | `.github/workflows/{ci.yml, release.yml}`, `.gitignore`, `LICENSE`, `README.md`, `pyproject.toml`, `docs/iterations/iteration_01_bughunter_and_security_audit.md`, `tests/{__init__.py, conftest.py, test_bhs_iter01.py, test_direct_write_provider.py, test_env_and_session.py, test_iter16_venue_contract.py, test_live_route_driver_and_l2.py, test_rest_feed_and_websocket.py}`, `tests/golden/*` (18 files) |

---

## 2. Pruned False Positives (Discarded Before Planning)

1. **`FP-01` — `build_kite_ws_single_packet` integer `0` sentinel defaults (`websocket.py:362-426`)**: Default `0` parameters (`open_scaled: int = 0`, `avg_price_scaled: int = 0`) belong to the public test-frame builder signature (`inspect.signature`); inbound wire decoding (`_decode_single_kite_packet`) already preserves exact `0` values without falsiness fallback. Discarded to preserve signature compatibility.
2. **`FP-02` — `tests/conftest.py` static `/quote` golden payload routing (`conftest.py:114-116`)**: `build_kite_mock_transport` intentionally serves deterministic `quote_full.json` / `quote_ltp.json` golden fixtures for offline contract suites. Discarded.
3. **`FP-03` — `execution_ids_trading_day_scoped=False` (`manifest.py:66`)**: Zerodha Kite Connect v3 `order_id` values embed the `YYMMDD` date prefix (`220303000308932`), making venue order IDs unique across trading days rather than recycled daily. Discarded.

---

## 3. Confirmed Findings Matrix (`OCR-01` .. `OCR-10`)

| ID | Severity | OCR Rule Group | Target Modules | Summary of Confirmed Bug / Optimization | Status / Commit |
|---|---|---|---|---|---|
| `OCR-01` | **High** | Security & Trust Boundaries | `feeds/request_base.py` | Raw endpoint paths passed to `request()`, `async_request()`, or `fetch_csv_endpoint()` allow scheme-qualified (`https://evil.example/x`) or protocol-relative (`//evil.example/x`) URLs and `..` / `%2e%2e` traversal, overriding `httpx.Client(base_url=...)` and exfiltrating `Authorization: token api_key:access_token` to arbitrary hosts. | Completed (`f306489`) |
| `OCR-02` | **High** | Correctness & Boundary Logic | `direct_write_provider.py`, `feeds/stock.py` | `_send_place_order` converts invalid/non-numeric `venue_extensions["trigger_price"]` to `Decimal("0")` and silently drops `<= 0` trigger prices on `LIMIT`/`MARKET` orders instead of rejecting; skips `spec.tick_size` checks on `venue_extensions["trigger_price"]` / `["new_trigger_price"]`; `_send_amend_order` omits `new_quantity <= prior.filled_quantity`, `spec.max_qty`, `new_disclosed_quantity <= prior.quantity` (when `new_quantity` is omitted), and `validity == "TTL"` (`validity_ttl >= 1`, also missing in `stock.py:modify_order`). | Completed (`091b972`) |
| `OCR-03` | **High** | Correctness & Trust Boundaries | `direct_write_provider.py`, `live_route_driver.py` | `lookup_client_order_id` returns an unrelated order's `client_order_id` whenever two distinct orders share a Kite strategy grouping `tag`, causing `fetch_open_orders` to corrupt `_order_id_by_coid`; `lookup_venue_order_id` / `_send_amend_order` / `_send_cancel_order` allow cross-account order ID lookup and overwrite tracked state across accounts; `ZerodhaLiveRouteDriver.get_order` fails to reconcile `client_order_id`s `> 20` chars hashed via `derive_zerodha_order_tag` (`ZK<18-hex>`). | Completed (`bffa0c3`) |
| `OCR-04` | **High** | Concurrency, Async & Parity | `feeds/stock.py` | `async_get_kline` calls synchronous `_resolve_instrument_token` (executing blocking sync HTTP `get_quote` inside the asyncio event loop!), skips `count > 0` validation, formats `datetime` `from_dt`/`to_dt` with raw `str(dt)` (`+00:00`) instead of Kite IST `'yyyy-mm-dd hh:mm:ss'`, and uses `bool("false") == True` on `continuous`/`oi`; `async_get_balance` and `get_account`/`async_get_account` ignore `segment`; `get_tick`/`async_get_tick` lack `mode` validation/parity & token registration; `get_position`/`async_get_position` lack `bucket in {"net", "day"}` validation/parity. | Completed (`a0b53a2`) |
| `OCR-05` | **High** | Correctness & Boundary Logic | `_paper_mixin.py`, `live_route_driver.py` | Local paper ledger keys positions by `(account_id, symbol)` without `product` (`CNC` vs `MIS` vs `NRML`), allowing `CNC` delivery sells to consume intraday `MIS` positions and overwriting multi-product `seed_positions`; mishandles `STOP_LIMIT` (`SL` fills before stop trigger!), `STOP_MARKET` (`SL-M` never triggers!), `LIMIT` without `price`, `TimeInForce.FOK` (not rejected), and `TimeInForce.IOC` (left resting `OPEN` instead of immediate cancel + margin unlock); partial-fill matching over-fills `order.quantity` instead of remaining quantity and overwrites VWAP `avg_fill_price`. | Completed (`29876bc`) |
| `OCR-06` | **Medium** | Correctness & Boundary Logic | `containers/positions.py`, `symbols.py`, `tickers.py`, `bars.py` | `ZerodhaPositionData(payload, "NSE:TCS", "STK")` leaves `_target_symbol=None` and contaminates `NSE:TCS` with `rows[0]` (`NSE:INFY`); bare ticker lookups (`"SBIN"`) in `positions.py` and `symbols.py` match the first exchange ambiguously when both `NSE` and `BSE` rows exist; `ZerodhaTickerData._compute_decimals_inr` does not aggregate duplicate top-of-book depth prices like `ZerodhaOrderBookData`; `ZerodhaBarData` omits `open_interest` from `get_all_data()` and skips high/low clamping. | Completed (`5a48bd2`) |
| `OCR-07` | **Medium** | Correctness & Boundary Logic | `containers/_helpers.py`, `live_route_driver.py`, `normalization.py` | `extract_kite_margins_metrics` falls back to positive `cash` when `seg["net"] < 0` (margin deficit!), falsely reporting positive `available_margin`; `fetch_fills` sorts `fill_id` lexicographically (`"100" < "99"`), disagreeing with numeric `is_fill_after_cursor` and re-emitting duplicate fills; `parse_zerodha_timestamp_utc` masks `Decimal`/fractional epochs (`"1733803200.5"`) and official Kite `/trades` time-only IST timestamps (`"09:24:25"`) with `datetime.now(UTC)`. | Completed (`d6ade77`) |
| `OCR-08` | **Medium** | Concurrency, Lifecycle & Security | `websocket.py`, `typed_ports.py`, `errors.py` | `ZerodhaMarketStream` stores unredacted WS error text in `_last_error`, raises raw `JSONDecodeError` on non-JSON text frames, sleeps uninterruptibly (`time.sleep(60)`) after `stop()` instead of `_stop_event.wait(...)`, and omits bounded thread join; `ZerodhaMarketSessionAdapter.verify_paid_market_data_access()` permanently latches `_paid_access_denied=True` on transient 429/5xx/network failures instead of only `PermissionException`, and lacks thread locks; `errors.py` misses URL-encoded `%3D` (`=`) secret tokens. | Completed (`ce5fb87`) |
| `OCR-09` | **Medium** | Correctness & Hygiene | `symbol_codec.py`, `instrument_rules.py`, `auth.py` | `InstrumentTokenRegistry.register` leaves stale reverse/forward entries when exchanges reuse `instrument_token`s across derivative expiries; token helpers in `symbol_codec.py` accept `bool` (`True -> 1`); `project_zerodha_instrument_rules` filters `VALID_ZERODHA_EXCHANGES` before `normalize_zerodha_exchange`, making segment-alias normalization (`NFO-FUT`, `BSECDS`) unreachable; `extract_zerodha_credentials` splits multi-colon `"k:t:extra"` strings prematurely. | Completed (`4c907ce`) |
| `OCR-10` | **Low** | Maintainability & CI Hygiene | `pyproject.toml`, `.github/workflows/ci.yml` | PR CI builds sdist/wheel without validating `python -m twine check --strict dist/*`, and `[tool.pytest.ini_options]` omits `addopts = ["--strict-markers"]`. | Completed (`e5e3e59`) |

---

## 4. Detailed Verification & Remediation Specifications

### `OCR-01` — Relative REST/CSV Path SSRF, Authority-Override & Traversal Guard
- **Location**: `src/bt_api_zerodha/feeds/request_base.py:424-434, 534-565`
- **Trigger**: Calling `feed.request("//attacker.example/p")` or `feed.fetch_csv_endpoint("https://attacker.example/instruments")` sends `Authorization: token {api_key}:{access_token}` to `attacker.example` because `httpx.Client` treats scheme-qualified and `//authority` targets as full URLs overriding `base_url`.
- **Fix**: Introduce `_sanitize_relative_api_path(path)` enforcing non-empty relative path starting with single `/`, zero control chars, no `://`, no leading `//`, no `\`, no `#`, and no `.` / `..` segments (both raw and `unquote()`-decoded), preserving legitimate query strings on raw paths while guarding both `_resolve_endpoint` and `fetch_csv_endpoint`.

### `OCR-02` — Strict Pre-Dispatch Trigger-Price, Amend Bounds & TTL Validation
- **Location**: `src/bt_api_zerodha/direct_write_provider.py:686-820, 867-955`, `src/bt_api_zerodha/feeds/stock.py:694-738`
- **Trigger**:
  1. `OrderRequest(..., order_type=OrderType.LIMIT, venue_extensions={"trigger_price": "invalid"})` or `{"trigger_price": "-10"}` silently strips `trigger_price` and places a live order.
  2. `OrderRequest(..., venue_extensions={"trigger_price": "1540.03"})` or `AmendOrderRequest(..., venue_extensions={"new_trigger_price": "1540.03"})` bypasses `0.05` tick validation.
  3. `AmendOrderRequest` reducing `new_quantity` to `<= prior.filled_quantity` or setting `new_disclosed_quantity > prior.quantity` or `validity="TTL"` without `validity_ttl` enters the wire instead of rejecting pre-dispatch.
- **Fix**: Parse `trigger_price` / `new_trigger_price` with `default=None` and `> 0`, check effective trigger price against `spec.tick_size`, enforce `new_shares > prior_filled_shares`, `spec.max_qty`, `new_disclosed_quantity <= effective_shares`, `new_order_type in VALID_KITE_ORDER_TYPES`, `validity in VALID_KITE_VALIDITIES`, and `validity == "TTL"` requiring `validity_ttl >= 1` across `direct_write_provider.py` and `stock.py:modify_order`.

### `OCR-03` — Shared-Tag `client_order_id` Isolation, Multi-Account Ownership & Long-Tag Reconciliation
- **Location**: `src/bt_api_zerodha/direct_write_provider.py:368-425, 839-866, 995-1028`, `src/bt_api_zerodha/live_route_driver.py:725-745, 855-885`
- **Trigger**:
  1. Two orders on `"AB1234"` share `venue_extensions={"tag": "STRAT1"}`; `fetch_open_orders` resolves `lookup_client_order_id(oid_2, tag="STRAT1", account_id="AB1234")` to `oid_1`'s `client_order_id` and overwrites `_order_id_by_coid[coid_1] = oid_2`.
  2. `"ACCT_B"` amends/cancels `"ACCT_A"`'s `order_id`, bypassing ownership check because `lookup_tracked_order` returned `None`.
  3. `driver.get_order("AB1234", "NSE:INFY", client_order_id="long-strategy-client-order-0001")` returns `None` against `GET /orders` where Kite stored `tag="ZK..."`.
- **Fix**: Only map `(account_id, tag) -> client_order_id` in `lookup_client_order_id` when `oid_by_tag == str(venue_order_id)` (and never overwrite `_order_id_by_coid` in `fetch_open_orders` with `oid` when `coid` was unknown); reject cross-account `order_id` operations with `ORDER_ACCOUNT_MISMATCH` (`DEFINITE_REJECT`, 0 wire calls) and filter `lookup_venue_order_id` / `lookup_client_order_id` / `lookup_strategy_id` by `account_id`; match `derive_zerodha_order_tag(coid_clean)` in `ZerodhaLiveRouteDriver.get_order`.

### `OCR-04` — Non-Blocking Async Token Resolution & Full Sync/Async Feed Parity
- **Location**: `src/bt_api_zerodha/feeds/stock.py:104-137, 157-255, 306-343, 434-490, 854-910`
- **Trigger**: Calling `await feed.async_get_kline("NSE:UNKNOWN_SYM", "1m")` blocks the asyncio event loop via synchronous `self.get_quote`; `await feed.async_get_balance(segment="equity")` ignores `segment`; `feed.get_tick("NSE:INFY", mode="bad")` or `feed.get_position(bucket="bad")` silently falls back or returns `[]`; `await feed.async_get_kline(..., from_dt=datetime(...), continuous="false")` sends malformed `+00:00` timestamp and `continuous=1`.
- **Fix**: Implement `_async_resolve_instrument_token` via `await self.async_request("market_quote_ltp", ...)`, share strict `_validate_margin_segment`, `_validate_quote_mode`, `_validate_position_bucket`, and `_build_historical_query` helpers across all sync and async methods, and auto-register `instrument_token` on `get_tick` / `async_get_tick`.

### `OCR-05` — Local Paper Product-Bucket Isolation, `SL`/`SL-M`/`IOC`/`FOK` Semantics & Partial-Fill VWAP
- **Location**: `src/bt_api_zerodha/_paper_mixin.py:72-696`, `src/bt_api_zerodha/live_route_driver.py:216-226, 379-417, 454-476`
- **Trigger**: Holding `10` intraday `MIS` shares allows a `CNC` delivery sell in `local_paper`; `BUY` `STOP_LIMIT` (`stop_price=1560, price=1565`) fills immediately at `ask=1550`; `STOP_MARKET` never triggers; `TimeInForce.FOK` is not rejected; uncrossed `TimeInForce.IOC` stays `OPEN` with locked margin; partial fill + resting fill over-executes total shares.
- **Fix**: Key paper positions and short collateral by `(account_id, symbol, product)`; enforce `TimeInForce.FOK` -> `CapabilityNotSupportedError`; validate `LIMIT`/`STOP_LIMIT` `price > 0` and `STOP_LIMIT`/`STOP_MARKET` `stop_price > 0` + tick alignment; track `trigger_price` & `triggered` state in paper orders so `SL`/`SL-M` activate only when market price crosses `trigger_price`; immediately cancel uncrossed `IOC` orders and release their margin lock; settle partial fills using exact remaining shares and VWAP `avg_fill_price`; cap terminal paper history at `10_000`.

### `OCR-06` — Container Cross-Symbol Isolation, Depth BBO Aggregation & Candle OI/Clamping
- **Location**: `src/bt_api_zerodha/containers/{positions.py, symbols.py, tickers.py, bars.py}`
- **Trigger**: `ZerodhaPositionData(positions_json, "NSE:TCS", "STK")` returns `NSE:INFY`'s position; split depth orders at best bid/ask produce smaller `TickerData.bid_volume` than `OrderBookData.bid_volume_list[0]`; `ZerodhaBarData.get_all_data()` drops `open_interest`.
- **Fix**: Use `self._target_symbol or (self.symbol_name or None)` in `ZerodhaPositionData` with unambiguous suffix matching in `positions.py` and `symbols.py`; compute `ZerodhaTickerData` top-of-book via `parse_zerodha_depth_side`; clamp `high_price`/`low_price` and include `open_interest` in `ZerodhaBarData.get_all_data()`.

### `OCR-07` — Negative `net` Margin Deficit Clamping, Numeric `fill_id` Sort & IST `HH:MM:SS` / Fractional Timestamps
- **Location**: `src/bt_api_zerodha/containers/_helpers.py:216-225`, `src/bt_api_zerodha/live_route_driver.py:800-822`, `src/bt_api_zerodha/normalization.py:249-293`
- **Trigger**: `{"net": -15000.0, "available": {"cash": 50000.0}}` reports `available_margin = 50000.0`; same-ms fills `"99"` and `"100"` sort as `["100", "99"]` and re-emit `"100"`; `parse_zerodha_timestamp_utc("09:24:25")` or `parse_zerodha_timestamp_utc("1733803200.5")` returns current wall-clock time.
- **Fix**: Clamp explicit `"net"` directly via `max(Decimal("0"), net_val)`; sort fills with numeric-aware key matching `is_fill_after_cursor`; support `Decimal`/fractional epoch strings and IST `"%H:%M:%S"` / `"%H:%M"` in `parse_zerodha_timestamp_utc`.

### `OCR-08` — WebSocket Lifecycle/Redaction, URL `%3D` Secret Scrubbing & Typed-Port Transient Resilience
- **Location**: `src/bt_api_zerodha/websocket.py:456-465, 540-560, 718-733`, `src/bt_api_zerodha/typed_ports.py:57-148`, `src/bt_api_zerodha/errors.py:91-101`
- **Trigger**: WS error frame echoes token into `stream.last_error`; `stream.stop()` leaves reconnect loop sleeping up to 60s; transient 429/502 during `verify_paid_market_data_access()` permanently disables `is_market_ready()` for paid users; percent-encoded `request_token%3Dsecret%26` leaks in error text.
- **Fix**: Scrub WS `_last_error`, wrap invalid WS JSON in redacted `ContractError`, use `self._stop_event.wait(...)` + bounded thread join in `stop()`; guard `ZerodhaAccountSessionAdapter` and `ZerodhaMarketSessionAdapter` with `threading.RLock` and latch `_paid_access_denied` only on `PermissionException` / `PERMISSION_DENIED`; extend `_SECRET_PATTERNS` for `%3D`/`%26`.

### `OCR-09` — `InstrumentTokenRegistry` Bijection Hygiene, `bool` Token Guard, Alias Dead-Code Fix & Auth Split Guard
- **Location**: `src/bt_api_zerodha/symbol_codec.py:109-128, 168-189`, `src/bt_api_zerodha/instrument_rules.py:165-171`, `src/bt_api_zerodha/auth.py:162-181`
- **Trigger**: Reusing an `instrument_token` for a new contract leaves stale old symbol/token entries; `compute_instrument_token("NSE", True)` succeeds; dict instrument rows with `segment="NFO-FUT"` and no `exchange` are dropped before `normalize_zerodha_exchange`; `extract_zerodha_credentials({"access_token": "a:b:c"})` splits into `api_key="a"`.
- **Fix**: Evict stale bidirectional mappings in `InstrumentTokenRegistry.register`; reject `bool` in integer token functions; normalize `raw_exch` via `normalize_zerodha_exchange` in `project_zerodha_instrument_rules`; only split combined `access_token` when `stripped.count(":") == 1`.

### `OCR-10` — Packaging Strict Metadata Check in PR CI & Pytest Strict Markers
- **Location**: `pyproject.toml`, `.github/workflows/ci.yml`
- **Fix**: Add `twine>=5.0.0` to `[project.optional-dependencies].dev`, set `addopts = ["--strict-markers"]` in `[tool.pytest.ini_options]`, and run `python -m twine check --strict dist/*` after `python -m build` in `.github/workflows/ci.yml`.

---

## 5. Atomic Execution Log

- [x] `PLAN-OCR-01` (`8314b6f`): Add Iteration 02 Alibaba Open Code Review Delegate remediation plan
- [x] `OCR-01` (`f306489`): Harden relative REST/CSV API paths against scheme/authority SSRF & traversal
- [x] `OCR-02` (`091b972`): Enforce strict `trigger_price` parsing/tick-check, `amend_order` bounds & `TTL` invariants
- [x] `OCR-03` (`bffa0c3`): Fix shared-tag `client_order_id` corruption, cross-account order leak & hashed tag reconciliation
- [x] `OCR-04` (`a0b53a2`): Fix blocking sync HTTP inside `async_get_kline` and enforce full sync/async feed parity
- [x] `OCR-05` (`29876bc`): Isolate local paper positions by `product`, implement `SL`/`SL-M`/`IOC`/`FOK` & partial-fill VWAP
- [x] `OCR-06` (`5a48bd2`): Fix container cross-symbol isolation, depth BBO aggregation parity & candle OI/clamping
- [x] `OCR-07` (`d6ade77`): Fix negative `net` margin deficit clamping, numeric `fill_id` cursor sort & IST time-only timestamps
- [x] `OCR-08` (`ce5fb87`): Harden WebSocket stop/redaction, URL `%3D` secret scrubbing & typed-port transient resilience
- [x] `OCR-09` (`4c907ce`): Enforce `InstrumentTokenRegistry` bijection cleanup, `bool` guards, alias normalization & auth split guard
- [x] `OCR-10` (`e5e3e59`): Add `twine check --strict` to PR CI workflow and `strict_markers = true` to `pyproject.toml`

---

## 6. Final Dual-Mode Verification Summary

- `ruff format --no-cache --check src tests`: `37 files already formatted`
- `ruff check --no-cache src tests`: `All checks passed!`
- `mypy --config-file pyproject.toml src/bt_api_zerodha tests`: `Success: no issues found in 37 source files`
- Full L1+L2 `pytest -p no:rerunfailures -W error::pytest.PytestConfigWarning -W error::ResourceWarning tests -q`: `50 passed`
- Pure L1+L0 `pytest -p no:rerunfailures -W error::pytest.PytestConfigWarning -W error::ResourceWarning tests -q` (without `bt_api_py`): `49 passed, 1 skipped`
- Branch hygiene: `dev` clean, `main` untouched at `5ad3a3f`, zero credentials committed.
