# Iteration 01: BugHunter & Security Audit Remediation Plan (`bt_api_zerodha`)

- **Repository**: `bt_api_zerodha` (Branch: `dev` only; `main` frozen at `5ad3a3f`)
- **Audit Baseline**: `6d65135` (`ZER-05`, `bt_api_base>=1.0.0,<2.0.0`, Python `>=3.11`, 56 tracked files / 35 `.py` modules)
- **Methodology**:
  - `claude-bughunter`: Deep static control-flow, state-machine, write-safety idempotency, financial `Decimal` boundary, frozen-container lifecycle, concurrency/LRU eviction, and paper/live route-driver accounting audit.
  - `security-audit-skill`: Multi-phase defensive code security audit covering credential exfiltration via custom REST/WSS URLs, CR/LF header/URL injection, path-parameter traversal, gzip bomb / oversized WS frame DoS controls, `UnifiedError` context secret redaction, and GitHub Actions CI/CD supply-chain permissions.
- **Execution Discipline**: One atomic fix + deterministic offline regression test (`tests/test_bhs_iter01.py`) + full `ruff` / `mypy` / `pytest` verification + one atomic Git commit on `dev` per item (`BHS-01` .. `BHS-10`), followed by `PLAN-02` recording exact commit hashes.

---

## 1. Executive Summary & Severity Matrix

| ID | Severity | Category | Target Modules | Summary of Verified Finding & Root Cause | Status / Commit |
|---|---|---|---|---|---|
| `BHS-01` | **Critical** | Security / Transport & Auth | `environment.py`, `websocket.py`, `exchange_data.py`, `auth.py` | `validate_environment_url("live", ...)` and `_validate_wss_url` permit arbitrary third-party `https://` / `wss://` hosts and URLs containing `userinfo`, `?query`, or `#fragment` (exfiltrating `Authorization: token api_key:access_token` and `?api_key=...&access_token=...`); `get_rest_path` leaves unformatted `{placeholder}` tokens when `params` is empty and permits `/`, `..`, `%2e`, `%2f`, `?`, `#` path-parameter traversal/injection; `auth.py` calls `.strip()` before `validate_no_control_chars` (silently stripping leading/trailing `\r\n\t` instead of rejecting CR/LF injection) and lacks `token`/`public_key` slot fallback. | Completed (`51d13f6`) |
| `BHS-02` | **Critical** | BugHunter / Live Order Safety | `feeds/stock.py`, `direct_write_provider.py`, `normalization.py` | `ZerodhaRequestDataStock.make_order` (`stock.py:654`) uses `else "buy"`, silently turning any unrecognized `order_type`/`offset` typo (e.g. `"short-limit"`, `offset="close"`) into a **live BUY order**, and `int(to_decimal(volume))` silently truncates fractional shares (`2.9 -> 2`); `bool(ext["autoslice"])` in `direct_write_provider.py:788` turns string `"false"` into `autoslice=True`; `int(...)` on integer extensions accepts `bool` and truncates floats; `place_order` allows `LIMIT`/`SL` without `price > 0`, `SL`/`SL-M` without `trigger_price > 0`, `disclosed_quantity > quantity`, and `variety="iceberg"` without `iceberg_legs` (`2..10`) / `iceberg_quantity`. | Completed (`7dde040`) |
| `BHS-03` | **High** | BugHunter & Security / Error & Write Safety | `errors.py` | `ZerodhaErrorTranslator.translate` stores unredacted `msg` and `raw_error` in `UnifiedError.original_error` and `context["raw_response"]` (leaking echoed `access_token`/`api_key`/`checksum`), and treats `err_type == ""` as success in `ERROR_MAP`; HTTP `>=500`/`408` responses mentioning `"access_token"`/`"api_key"` without `error_type` are misclassified as `INVALID_API_KEY` (`is_auth_error=True`), conflating transient gateway faults with auth failure; `"instrument" in msg_plain` misclassifies batch-limit `InputException` (`"Maximum 500 instruments allowed"`) as `INVALID_SYMBOL`; `extract_zerodha_error_from_exception` uses `json.loads(raw_text[idx:])` which fails whenever trailing text follows the JSON body. | Completed (`d97c578`) |
| `BHS-04` | **High** | BugHunter / Financial Containers | `containers/tickers.py`, `orderbooks.py`, `orders.py`, `positions.py`, `accounts.py`, `bars.py`, `symbols.py`, `trades.py`, `feeds/stock.py` | `extract_zerodha_quote_row` falls back to the first symbol entry in `data` when `target_symbol` is missing from a multi-symbol `/quote` response, contaminating `NSE:INFY` Ticker/OrderBook snapshots with another symbol's price (e.g. `NSE:TCS`); `feed.cancel_order()` normalizes `{"data": {"order_id": "..."}}` to `OrderStatus.SUBMITTED` instead of `OrderStatus.CANCELED`; calling `freeze()` before `get_all_data()`/`deepcopy()` raises `FrozenContainerError` / `TypeError`, and `get_bid_price_list()` returns `tuple` instead of `list` after `freeze()`; zero-quantity Demat holdings report `"LONG"` instead of `"NET"`. | Completed (`e3899c2`) |
| `BHS-05` | **High** | BugHunter & Security / WebSocket Stream | `websocket.py` | `ZerodhaMarketStream.handle_raw_frame` lacks a pre-decode frame size ceiling (`max_frame_bytes`) and trailing-byte framing validation; `dedup_key` for `ltp` (8B) and `quote` (28B/44B) packets uses `exch_ts=0` + `last_price`, causing downstream deduplicators to drop legitimate `A -> B -> A` price return ticks (and intra-second `full` orderbook updates / `A -> B -> A` order price re-amendments); upgrading subscription mode (`quote:NSE:INFY` -> `full:NSE:INFY`) leaves stale topic strings in `self._topics` that downgrade mode back to `quote` upon reconnect; missing `set_session_generation()`. | Completed (`125b595`) |
| `BHS-06` | **High** | BugHunter & Security / Feed Lifecycle & Gzip DoS | `feeds/request_base.py`, `instrument_rules.py`, `exchange_data.py` | `ZerodhaRequestData.__init__` eagerly allocates an `AsyncHttpEngine` (`httpx.AsyncClient`) even for sync-only consumers, lacks `__enter__`/`__exit__` and `__aenter__`/`__aexit__` context managers, and accepts `bool`/negative/non-finite `timeout_sec` and `max_read_retries`; `parse_kite_instruments_csv` runs unbounded `gzip.decompress(raw_csv)` (vulnerable to gzip decompression memory exhaustion) and `fetch_csv_endpoint` skips HTTP-200 JSON error envelope detection. | Completed (`7d0e589`) |
| `BHS-07` | **High** | BugHunter / `ZerodhaLiveRouteDriver` & Paper Ledger | `_paper_mixin.py`, `live_route_driver.py` | In `_paper_amend_order` (`_paper_mixin.py:372-386`), `_release_paper_order_lock_locked` runs BEFORE checking `bal["free"] < required`, permanently losing the resting BUY order's margin lock when an amend is rejected for insufficient margin; `local_paper` permits duplicate `client_order_id` overwrites, allows unbacked `MARKET` `BUY`s (driving `free` cash negative) and unlimited unbacked `SELL`s, skips symbol/lot validation and crossing-BBO fill matching on `amend_order`, skips symbol ownership check on `cancel_order`, and leaves open position `mark_price` / `unrealized_pnl` stale after `seed_ticker` and in `get_account_summary`. | Completed (`adeb64c`) |
| `BHS-08` | **Medium** | BugHunter / `ZerodhaDirectWriteProvider` | `direct_write_provider.py`, `live_route_driver.py` | `_record_tracked_order` inserts into `self._order_id_by_tag` (`direct_write_provider.py:415`) but NEVER evicts from `self._order_id_by_tag` during LRU pruning, causing an unbounded memory leak; `ZerodhaDirectWriteProvider` lacks a `close()` / `_closed` guard, lacks `ORDER_SYMBOL_MISMATCH` pre-check on `amend_order`, and lacks pre-dispatch duplicate `client_order_id` protection per account. | Completed (`8eb1a7e`) |
| `BHS-09` | **Medium** | Security & Quality / Typed Ports & Lazy Init | `typed_ports.py`, `__init__.py` | `ZerodhaMarketSessionAdapter.is_market_ready()` returns `True` even after `verify_paid_market_data_access()` detects a Kite Personal Free plan (`PermissionException`); `ZerodhaAccountSessionAdapter.verify_once()` and `ZerodhaExecutionIdentityAssuranceAdapter` accept empty `user_id` or missing `broker == "ZERODHA"`; `src/bt_api_zerodha/__init__.py` eagerly imports all heavy runtime modules at package import time instead of PEP 562 lazy loading. | Completed (`94469ed`) |
| `BHS-10` | **Medium** | Supply-Chain Security / CI, Release & License | `.github/workflows/ci.yml`, `.github/workflows/release.yml`, `LICENSE` | `.github/workflows/ci.yml` is broken post-migration (installs legacy `bt_api_base>=0.15,<1.0`, lints deleted `bt_api_zerodha` path instead of `src tests`, omits `dev` branch, `mypy`, `ruff format --check`, Python `3.12`/`3.13`, `permissions: contents: read`, and `persist-credentials: false`); `release.yml` mixes OIDC `id-token: write` with legacy `PYPI_API_TOKEN` and rebuilds twice instead of consuming a verified build artifact; root MIT `LICENSE` file is missing. | Completed (`90cf293`) |

---

## 2. Detailed Technical Analysis & Remediation Specifications

### `BHS-01` — Live Host Allowlist, Base-URL Sanitization, Path-Segment Traversal Guard & Pre-Strip Control-Char Validation
- **Evidence**:
  - `src/bt_api_zerodha/environment.py:165-190`: `validate_environment_url("live", url)` checks only scheme (`https`/`wss`) and non-empty `host`, permitting arbitrary third-party hosts as well as `userinfo`, `?query`, and `#fragment`.
  - `src/bt_api_zerodha/websocket.py:92-111`: `_validate_wss_url` similarly permits any `wss://` host and does not reject `userinfo`, query parameters, or fragments on base WSS URLs.
  - `src/bt_api_zerodha/exchange_data.py:181-193`: `get_rest_path` neither validates path template parameters against `/`, `\`, `..`, `%2e`, `%2f`, `%5c`, `?`, `#`, nor fails when required `{placeholder}` tokens remain unformatted.
  - `src/bt_api_zerodha/auth.py:85, 96, 174, 300, 358`: `.strip()` runs before `validate_no_control_chars`, silently stripping leading/trailing `\r`, `\n`, `\t`, `\x0b`, `\x0c` instead of rejecting control-character injection attempts, and `extract_zerodha_credentials` / `_get_extra_secret` do not bridge standard `bt_api_base` `CredentialBinding(public_key=..., private_key=...)` aliases.
- **Remediation**:
  - Enforce official Zerodha live host allowlists (`api.kite.trade`, `kite.zerodha.com`, `ws.kite.trade`) in `validate_environment_url` and `_validate_wss_url` unless explicit `allow_custom_host=True` is passed, and unconditionally reject `userinfo`, `?query`, and `#fragment` on base REST/login/WSS URLs.
  - Validate every `get_rest_path` parameter against control characters, `/`, `\`, `.` / `..` segments, percent-encoded `%2e`/`%2f`/`%5c`, `?`, and `#`, and raise `ContractError` if any `{...}` placeholder remains unformatted.
  - Enforce `validate_no_control_chars` **before** `.strip()` across `auth.py`, and support `bt_api_base` `CredentialBinding` `public_key`/`private_key` fallback cleanly.

### `BHS-02` — Eliminate Silent Live `BUY` Fallback on `make_order` & Harden Order Parameter Validation
- **Evidence**:
  - `src/bt_api_zerodha/feeds/stock.py:654, 676`: `make_order` defaults unrecognized `order_type` / `offset` inputs to `"BUY"` (`else "buy"`) and truncates non-integral `volume` via `int(to_decimal(volume, "0"))`.
  - `src/bt_api_zerodha/direct_write_provider.py:782-814, 1018-1028`: `bool(ext["autoslice"])` evaluates `bool("false") == True`; `int(ext[...])` accepts booleans (`True -> 1`) and truncates floats.
  - `src/bt_api_zerodha/feeds/stock.py:555-635`: `place_order` allows `order_type in {"LIMIT", "SL"}` without `price > 0`, `order_type in {"SL", "SL-M"}` without `trigger_price > 0`, `disclosed_quantity > quantity`, and `variety == "iceberg"` without valid `iceberg_legs` (`2..10`) and `iceberg_quantity > 0`.
- **Remediation**:
  - Require explicit `side` (`"BUY"`/`"SELL"`) or explicit `buy-*` / `sell-*` prefix in `make_order` (rejecting ambiguous `order_type` or conflicting `side` with `ContractError`), and enforce exact positive integer share quantities without `bool` or fractional truncation.
  - Add strict `parse_strict_int` and `parse_strict_bool` helpers (mapping `"true"/"1"` -> `True`, `"false"/"0"` -> `False`, rejecting invalid strings/booleans/floats) across `stock.py` and `direct_write_provider.py`.
  - Enforce `LIMIT`/`SL` `price > 0`, `SL`/`SL-M` `trigger_price > 0`, `0 <= disclosed_quantity <= quantity`, and `variety == "iceberg"` (`2 <= iceberg_legs <= 10`, `0 < iceberg_quantity < quantity`) pre-dispatch before entering the wire.

### `BHS-03` — Secret Redaction in `UnifiedError`, HTTP 5xx Ambiguity Precedence & `raw_decode` Error Extraction
- **Evidence**:
  - `src/bt_api_zerodha/errors.py:208, 224, 238, 249, 266`: `ZerodhaErrorTranslator.translate` embeds unredacted `msg` and `dict(raw_error)` into `UnifiedError.original_error` and `context["raw_response"]`.
  - `src/bt_api_zerodha/errors.py:253-289`: Generic `"access_token" in msg_plain or "api_key" in msg_plain` runs before `http_status >= 500` / `408`, causing HTTP 502/503/504 gateway errors mentioning token validation upstream to set `is_auth_error=True`.
  - `src/bt_api_zerodha/errors.py:229`: `"instrument" in msg_plain` inside `InputException` matches `"Maximum 500 instruments allowed"`, misclassifying batch-size errors as `INVALID_SYMBOL`.
  - `src/bt_api_zerodha/errors.py:304-315`: `json.loads(raw_text[idx:])` fails when `RequestFailedError` includes trailing text after the JSON payload.
- **Remediation**:
  - Recursively scrub sensitive values and keys (`api_key`, `api_secret`, `access_token`, `request_token`, `refresh_token`, `public_token`, `checksum`, `authorization`) in `UnifiedError.message`, `original_error`, and `context["raw_response"]`.
  - Prioritize HTTP `500..599` and `408` gateway/timeout statuses ahead of substring heuristics in `ZerodhaErrorTranslator.translate`, and ensure `classify_zerodha_error` sets `is_auth_error=False` whenever `is_ambiguous=True`.
  - Narrow `INVALID_SYMBOL` matching to explicit invalid-instrument phrases (`"invalid tradingsymbol"`, `"invalid instrument"`, `"unknown instrument"`, `"unknown symbol"`).
  - Use `json.JSONDecoder().raw_decode(raw_text[idx:])` in `extract_zerodha_error_from_exception`.

### `BHS-04` — Container Cross-Symbol Isolation, Cancel/Modify Ack Status, `freeze()` / `deepcopy` Safety & List Getters
- **Evidence**:
  - `src/bt_api_zerodha/containers/tickers.py:41-55`: When `target_symbol` is specified (e.g. `"NSE:INFY"`) and `data` is a symbol-keyed quote mapping (`{"NSE:TCS": {...}}`) lacking `"NSE:INFY"`, `extract_zerodha_quote_row` iterates `data.items()` and returns `"NSE:TCS"`'s quote row!
  - `src/bt_api_zerodha/feeds/stock.py:730, 758` & `containers/orders.py:143`: `DELETE /orders/:variety/:id` returns `{"status": "success", "data": {"order_id": "..."}}`; `ZerodhaOrderData` treats any status-less `{"order_id": "..."}` as `OrderStatus.SUBMITTED`, mislabeling cancelled orders in `feed.cancel_order()` as `SUBMITTED`.
  - `src/bt_api_zerodha/containers/*`: Calling `.freeze()` before `.init_data()` blocks lazy `init_data()` on `get_all_data()` / `extract_decimals_inr()` / `extract_decimal_levels()` with `FrozenContainerError`; `ZerodhaOrderBookData.get_bid_price_list()` returns `tuple` after `freeze()`; `ZerodhaPositionData` sets `position_side="LONG"` when Demat holding `qty == 0`.
- **Remediation**:
  - In `extract_zerodha_quote_row`, when `target_symbol` is provided and `data` contains symbol-keyed quote sub-dicts (`":" in k` or quote dicts under other symbol keys) without matching `target_symbol`, return `({}, False, want)` instead of falling back to another symbol's row.
  - Add `ack_order_status: OrderStatus = OrderStatus.SUBMITTED` parameter to `ZerodhaOrderData` and pass `OrderStatus.CANCELED` in `feed.cancel_order()` and `OrderStatus.ACCEPTED` in `feed.modify_order()`.
  - Ensure `freeze()` across all Zerodha containers initializes `init_data()` before freezing, cache decimal levels/metrics so post-freeze getters require zero attribute writes, normalize `ZerodhaOrderBookData.get_*_list()` to always return `list`, support `copy.deepcopy()` on frozen containers, and return `position_side="NET"` for zero-quantity Demat holdings.

### `BHS-05` — WebSocket Pre-Decode Frame DoS Cap, Monotonic `dedup_key`, Reconnect Mode SSoT & Session Generation Sync
- **Evidence**:
  - `src/bt_api_zerodha/websocket.py:245-272, 549-646`: No `max_frame_bytes` check before decoding binary or JSON frames, and `decode_kite_ws_binary_frame` ignores trailing unparsed bytes when `offset != n`.
  - `src/bt_api_zerodha/websocket.py:576, 617, 637`: `ltp`/`quote` packets have `exch_ts == 0`, producing identical `dedup_key`s on `A -> B -> A` price return ticks; `full` orderbooks share `dedup_key` across multiple updates within the same epoch second; re-amended orders returning to a prior price collide on `dedup_key`.
  - `src/bt_api_zerodha/websocket.py:488-525, 677-684`: Upgrading `"quote:NSE:INFY"` to `"full:NSE:INFY"` keeps both strings in `self._topics`, causing reconnect `sorted(self._topics)` to replay `"full"` then `"quote"` (downgrading mode!).
- **Remediation**:
  - Enforce `max_frame_bytes` (default `1_048_576` bytes = 1 MiB) in `handle_raw_frame` and `decode_kite_ws_binary_frame` before JSON/packet allocation, and reject trailing garbage bytes (`offset != n`).
  - Include a stream-monotonic frame/packet counter in market and order `dedup_key`s (or `checksum` / `exchange_update_timestamp` + sequence) so legitimate `A -> B -> A` transitions and intra-second depth updates are never dropped.
  - Rebuild reconnect subscription frames directly from `self._subscribed_tokens` (`token -> active_mode`) instead of raw `self._topics` history, clean up modes on `unsubscribe`, and expose `set_session_generation(generation: int)`.

### `BHS-06` — Feed Lazy Async Engine, Context Managers, Retry/Timeout Guards & Streaming Gzip Size Cap
- **Evidence**:
  - `src/bt_api_zerodha/feeds/request_base.py:180-245`: Eagerly instantiates `AsyncHttpEngine` on every sync `ZerodhaRequestData`, accepts `bool`/negative/non-finite `timeout_sec` and `max_read_retries`, and lacks `with` / `async with` context managers.
  - `src/bt_api_zerodha/instrument_rules.py:40-46` & `feeds/request_base.py:540-575`: `gzip.decompress(raw_csv)` has no decompressed byte ceiling, and `fetch_csv_endpoint` does not translate HTTP-200 JSON error responses.
- **Remediation**:
  - Validate `timeout_sec` (`finite > 0`, non-bool) and `max_read_retries` (`int` in `0..10`, non-bool); lazily construct `AsyncHttpEngine` on first `async_http_engine` / `async_request` access under lock; add `__enter__`/`__exit__` and `__aenter__`/`__aexit__`.
  - Stream-decompress gzipped CSV payloads via `gzip.GzipFile` with `max_decompressed_bytes = 64 * 1024 * 1024` (64 MiB), and detect/raise `RequestFailedError` if `fetch_csv_endpoint` receives an HTTP-200 JSON `{"status": "error", ...}` payload.

### `BHS-07` — `ZerodhaLiveRouteDriver` & Local Paper Margin-Lock Atomicity, Short/Market Checks, Crossing Amend & MTM PnL
- **Evidence**:
  - `src/bt_api_zerodha/_paper_mixin.py:372-386`: `_paper_amend_order` releases the existing BUY margin lock before checking `bal["free"] < required`, failing to restore the original lock on `MarginException` rejection.
  - `src/bt_api_zerodha/_paper_mixin.py:259-340, 345-445`: `local_paper` allows duplicate `client_order_id` overwrites, skips margin reservation/checks on `MARKET` `BUY` orders and `SELL` orders (allowing negative `free` cash and unbacked sells), skips symbol/quantity/lot validation and crossing-BBO fill execution in `_paper_amend_order`, skips symbol mismatch validation in `_paper_cancel_order`, and leaves `_paper_positions` `mark_price` / `unrealized_pnl` stale on `seed_ticker` and in `get_account_summary`.
- **Remediation**:
  - Make `_paper_amend_order` margin delta check atomic (check `bal["free"] + old_locked < required` before mutating locks so rejected amends leave the original lock intact!), validate symbol match + positive integer/lot-aligned `new_quantity`, and immediately fill amended orders that cross the seeded BBO.
  - Reject duplicate `client_order_id` per account in `_paper_place_order`; enforce margin sufficiency on `MARKET` `BUY` orders and holdings / short-margin collateral checks on `SELL` orders (locking short margin or long shares across resting `SELL` orders); verify symbol ownership on `_paper_cancel_order`; dynamically mark `_paper_positions` (`mark_price` & `unrealized_pnl`) on `seed_ticker` and aggregate open paper position `unrealized_pnl` in `get_account_summary`.

### `BHS-08` — `ZerodhaDirectWriteProvider` Tag Eviction Fix, Lifecycle Close Guard, Limit Price Pre-Check & Duplicate `client_order_id` Guard
- **Evidence**:
  - `src/bt_api_zerodha/direct_write_provider.py:408-447`: `_record_tracked_order` populates `self._order_id_by_tag[(account_id, tag_str)] = oid_str` without ever evicting stale entries when `_coid_by_order_id` exceeds `_max_tracked_orders`.
  - `src/bt_api_zerodha/direct_write_provider.py:350-380, 620-760`: Missing `close()` / `_closed` lifecycle enforcement, missing pre-dispatch `price > 0` check for `OrderType.LIMIT` / `OrderType.STOP_LIMIT`, and missing pre-dispatch duplicate `client_order_id` rejection per account.
- **Remediation**:
  - Evict matching `(evicted_snap.account_id, evicted_tag)` entries from `self._order_id_by_tag` during LRU pruning.
  - Add `close()` / `is_closed` and `_ensure_open()` guard on `reserve_native_identity` and `send_single_write` (wired to `ZerodhaLiveRouteDriver.close()`).
  - Reject `OrderType.LIMIT` and `OrderType.STOP_LIMIT` orders missing `price > 0` and duplicate per-account `client_order_id` submissions pre-dispatch with `WriteStatus.DEFINITE_REJECT` (`0` wire calls).

### `BHS-09` — Typed Ports Market/Identity Hardening & PEP 562 Lazy Top-Level Exports
- **Evidence**:
  - `src/bt_api_zerodha/typed_ports.py:92-190`: `ZerodhaMarketSessionAdapter.is_market_ready()` still returns `True` after `verify_paid_market_data_access()` fails with `PermissionException`; `ZerodhaAccountSessionAdapter.verify_once()` does not verify non-empty `user_id`; `ZerodhaExecutionIdentityAssuranceAdapter` allows empty `broker == ""`.
  - `src/bt_api_zerodha/__init__.py`: Eagerly imports all runtime modules on package import.
- **Remediation**:
  - Track paid market-data permission state in `ZerodhaMarketSessionAdapter` so `is_market_ready()` returns `False` once `PermissionException` is observed (resetting on credential refresh/update); require non-empty `user_id` and `broker == "ZERODHA"` in `ZerodhaAccountSessionAdapter` and `ZerodhaExecutionIdentityAssuranceAdapter`.
  - Refactor `src/bt_api_zerodha/__init__.py` to PEP 562 lazy `__getattr__` + `__dir__` with `TYPE_CHECKING` static export parity.

### `BHS-10` — GitHub Actions CI/Release Supply-Chain Hardening & Root MIT `LICENSE`
- **Evidence**:
  - `.github/workflows/ci.yml`: Installs incompatible `bt_api_base>=0.15,<1.0`, runs `ruff check bt_api_zerodha tests` (non-existent path), lacks `permissions: contents: read`, `persist-credentials: false`, `dev` trigger, Python `3.12`/`3.13`, `ruff format --check`, and `mypy`.
  - `.github/workflows/release.yml`: Rebuilds package twice, lacks `persist-credentials: false`, and mixes OIDC `id-token: write` with legacy `password: ${{ secrets.PYPI_API_TOKEN }}`.
  - Root `LICENSE` file is missing despite `pyproject.toml` specifying MIT license.
- **Remediation**:
  - Rewrite `.github/workflows/ci.yml` with `permissions: contents: read`, `persist-credentials: false`, `main`/`master`/`dev` triggers, Python `3.11`–`3.13` matrix, `ruff format --check src tests`, `ruff check src tests`, `mypy --config-file pyproject.toml src/bt_api_zerodha tests`, `pytest -W error::ResourceWarning tests/`, and `python -m build`.
  - Harden `.github/workflows/release.yml` into isolated least-privilege `build` (`contents: read`, `twine check`, `actions/upload-artifact@v4`), `github-release` (`contents: write`), and `pypi-publish` (`id-token: write` OIDC Trusted Publishing consuming the verified artifact without raw `PYPI_API_TOKEN`).
  - Add root MIT `LICENSE` file and offline workflow/license contract assertions in `tests/test_bhs_iter01.py`.

---

## 3. Execution Log & Final Verification Gate

- [x] `PLAN-01` (`d01582e`): Add Iteration 01 BugHunter & Security Audit remediation plan
- [x] `BHS-01` (`51d13f6`): Live host allowlist, base-URL sanitization, path-segment traversal guard & pre-strip control-char auth hardening
- [x] `BHS-02` (`7dde040`): Eliminate silent live `BUY` fallback in `make_order` & enforce strict Kite order parameter invariants
- [x] `BHS-03` (`d97c578`): Secret redaction in `UnifiedError` context, HTTP 5xx ambiguity precedence, narrow `INVALID_SYMBOL` & `raw_decode`
- [x] `BHS-04` (`e3899c2`): Container cross-symbol quote/orderbook isolation, cancel/modify ack status, `freeze()`/`deepcopy` safety & list getters
- [x] `BHS-05` (`125b595`): WebSocket pre-decode frame size DoS cap, monotonic `dedup_key`, reconnect mode SSoT & `set_session_generation`
- [x] `BHS-06` (`7d0e589`): Lazy async HTTP engine creation, feed context managers, timeout/retry guards & streaming gzip CSV size cap
- [x] `BHS-07` (`adeb64c`): Fix `local_paper` failed-amend lock loss, `MARKET`/`SELL` margin & holdings checks, duplicate `client_order_id`, crossing amend & MTM PnL
- [x] `BHS-08` (`8eb1a7e`): Fix `ZerodhaDirectWriteProvider` `_order_id_by_tag` eviction leak, `close()` guard, `LIMIT` price check & duplicate `client_order_id`
- [x] `BHS-09` (`94469ed`): Harden Typed Ports (`is_market_ready` Personal-plan tracking & strict `user_id`/`broker`) and PEP 562 lazy `__init__.py`
- [x] `BHS-10` (`90cf293`): Harden GitHub Actions `ci.yml` & `release.yml` supply-chain security and add root MIT `LICENSE`

### Final Verification Summary (`dev` branch, `main` untouched at `5ad3a3f`)
- **Ruff Format & Lint**: `ruff format --check src tests` & `ruff check src tests` -> **0 errors across 36 Python files**
- **Strict Mypy**: `mypy --config-file pyproject.toml src/bt_api_zerodha tests` -> **Success: no issues found in 36 source files**
- **Full L1 + L2 Pytest (`-W error::ResourceWarning`)**: **40 passed, 0 failed, 0 warnings**
- **Pure L1 + L0 Pytest (without `bt_api_py`, `-W error::ResourceWarning`)**: **39 passed, 1 skipped, 0 failed, 0 warnings**
