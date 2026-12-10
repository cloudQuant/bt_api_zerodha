# bt_api_zerodha

Zerodha Kite Connect v3 (`ZERODHA___STK`) L1 venue provider for `bt_api` (`bt_api_base >= 1.0.0, < 2.0.0`, Python `>= 3.11`).

## Architecture & Entry Point

`bt_api_zerodha` uses `src/` layout and exposes a single `bt_api.providers` manifest entry point:

```toml
[project.entry-points."bt_api.providers"]
zerodha = "bt_api_zerodha.manifest:build_manifest"
```

## Official Kite Connect v3 Coverage & Honest Boundaries

- **Hosts & Environment Isolation**:
  - `environment="live"` targets `https://api.kite.trade`, OAuth login `https://kite.zerodha.com/connect/login?v=3`, and WebSocket `wss://ws.kite.trade`.
  - Zerodha offers **no** official API sandbox/UAT server: `sandbox` / `testnet` / `uat` fail closed with `ContractError`, and `environment="paper"` is strictly isolated from live Zerodha hosts (`https://mock.kite.local` for wire tests or `execution_backend="local_paper"` with `simulated=True`).
- **Authentication & Checksums**:
  - `X-Kite-Version: 3` and `Authorization: token {api_key}:{access_token}` with strict validation on both `api_key` and `access_token`.
  - OAuth `request_token` exchange (`POST /session/token` with `SHA-256(api_key + request_token + api_secret)`), approved-platform token renewal (`POST /session/refresh_token`), `DELETE /session/token` logout, Postback WebHook SHA-256 verification, and daily `06:00 IST` regulatory flush check.
- **Real REST & Binary WebSocket**:
  - Quotes (`/quote`, `/quote/ohlc`, `/quote/ltp`), gzipped `/instruments` CSV, Historical Candles (`/instruments/historical/{instrument_token}/{interval}` across all 8 official intervals `minute`..`day`), Big-Endian multi-packet binary WebSocket (`8B` `ltp`, `28B/32B` index, `44B` `quote`, `184B` `full` 5-depth + text JSON order postbacks), Orders & Trades (`POST/PUT/DELETE /orders/{variety}*`, `GET /orders*`, `GET /trades`), Portfolio (`GET /portfolio/positions`, `GET /portfolio/holdings`, `PUT /portfolio/positions`), GTT (`/gtt/triggers*`), and Margin/Charges calculators (`/margins/orders`, `/margins/basket`, `/charges/orders`).
  - Single-attempt `ZerodhaDirectWriteProvider` consuming `WriteAdmissionGrant` once, projecting new order acks as `SUBMITTED` (never auto-`FILLED`), and classifying post-wire timeouts / 5xx / `NetworkException` / `GeneralException` / `DataException` as `EXECUTION_UNKNOWN` with zero retries.
- **Unavailable / Excluded Capabilities**:
  - `cancel_all` is **excluded** from `manifest.capabilities` (Kite Connect v3 has no bulk cancel-all endpoint).
  - Discontinued Bracket Order (`variety="bo"`), fake weekly interval (`"1W"`/`"week"`), headless password+TOTP bypass, and Mutual Fund bank-payment order placement (`POST /mf/orders`) are marked unavailable and fail closed.
  - Paid Kite Connect (`₹500/month`) is required for live quotes, WebSocket streaming, and historical candles; Personal (Free) keys support orders, GTT, margins, and portfolio only.

## Verification

```bash
pytest -W error::ResourceWarning tests/ -v
ruff check src tests
mypy --config-file pyproject.toml src/bt_api_zerodha tests
```
