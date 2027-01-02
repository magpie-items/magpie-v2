# Magpie v2 (`magpie-v2`) — Rust Vinted Alerts, API Companion & Autobuy Engine (`v2.0.0-alpha.8`)

> **Alpha Prerelease — For Testing Only:** Magpie v2 is currently in early public alpha (`v2.0.0-alpha.8`) for testing only. Start in safe `open_instant` or `fast_hold` mode with low spend caps and run live `doctor` checks before testing payment modes.

Independent open-source Rust companion for real-time **Vinted alerts**, **Vinted API / SSE / webhook feeds**, **Vinted auto-reserve (`fast_hold`)**, and **Vinted autobuy / autocop** across **27 Vinted markets** (`vinted.co.uk`, `vinted.fr`, `vinted.de`, `vinted.it`, `vinted.es`, `vinted.nl`, `vinted.pl`, `vinted.com`, `vinted.com.au`, and EU/UK regions). Magpie v2 connects to [Vinotify](https://vinotify.me) Integration API alerts or local webhooks, speaks raw Chrome DevTools Protocol (CDP) over WebSockets with zero Playwright and zero Node.js overhead, and includes a browser GUI setup wizard, local HTTP control API, and MCP server.

> **Disclaimer & Account Safety Notice:** Magpie v2 is an independent open-source project running 100% locally on your own device. It is not affiliated with or endorsed by Vinted. Browser automation may violate Vinted policies or trigger rate limits, verification challenges, or account restrictions. Magpie NEVER creates, warms, hosts, or sells Vinted accounts, and NEVER exports cookies, storage, passwords, or payment card fields.

## Vinted Alerts, API Integrations & Supported Markets

- **Real-Time Vinted Alerts & Notifications:** Streams instant listing events over HTTP/2 SSE from the Vinotify Integration API (`GET /api/v1/integrations/events/stream`) with automatic batch long-poll fallback (`POST /api/v1/integrations/events/batch`), `/discovery/v2` search sync, and an optional local webhook endpoint (`POST /webhook`) for custom Vinted monitor or notifier pipelines.
- **Vinted Monitor, Deal Filter & Reselling Workflows:** Evaluates incoming Vinted deals in `< 50 µs` with brand, keyword, size, price, seller review/rating, estimated total, and repost filters, plus JSON/CSV local order exports and optional Vinotify Reselling V3 sync.
- **Local Control HTTP API & MCP Server:** Exposes a loopback-only REST API (`http://127.0.0.1:43121/api/*`) and Model Context Protocol (MCP) server (`POST /mcp` and `--mcp-stdio`) for scripts and local AI agents (Claude Code, Cursor, Codex).
- **27 Supported Vinted Markets:** `UK` (`vinted.co.uk`), `FR` (`vinted.fr`), `DE` (`vinted.de`), `IT` (`vinted.it`), `ES` (`vinted.es`), `NL` (`vinted.nl`), `PL` (`vinted.pl`), `US` (`vinted.com`), `AU` (`vinted.com.au`), `IE`, `BE`, `LU`, `AT`, `PT`, `CZ`, `SK`, `LT`, `LV`, `HU`, `RO`, `HR`, `SI`, `FI`, `SE`, `DK`, `GR`, and `EE`.

## Architecture Highlights

- **Sub-millisecond Feed Ingest & Pre-Compiled Rules (`< 50 µs`):**
  - Primary SSE push client (`GET /api/v1/integrations/events/stream` on `https://vinotify.me`) over persistent HTTP/2 + `TCP_NODELAY`, handling `ready` (including `cursor_expired` recovery and zero-restart `search_ids` sync when `search_allowlist` is empty), `item`, `reconnect`, `error` (`unauthorized` fail-closed disarm), `: keepalive`, `410`, `429 Retry-After`, and `401/403`.
  - Automatic fallback to `POST /api/v1/integrations/events/batch` long-poll with periodic `/discovery/v2` search sync and account fingerprint verification.
  - Optional loopback webhook receiver (`POST /webhook`) with constant-time shared-secret verification accepting both schema-v2 and legacy `new_items` payloads.
  - Pre-compiled rule engine (Unicode NFD diacritic folding + ASCII zero-alloc fast-path) with `pre_alert` priority boost, seller review/rating/blocklist filters (`hide_new_sellers`, `min_seller_reviews`, `min_seller_rating`, `blocked_sellers`), conservative estimated-total pre-filtering (`max_estimated_total_minor`), `highlight_words`, local repost suppression (`hide_reposts_window_seconds`), and full multi-reason rejection diagnostics.
- **Raw Rust CDP Engine (`tokio-tungstenite`) & Multi-Profile Local Runner:**
  - Connect multiple local Chrome profiles you own via `browser.profiles` plus `--profile <NAME>`, `--cdp-port <PORT>`, and `--user-data-dir <DIR>`.
  - Keeps pre-warmed Vinted tabs parked per market (`https://www.vinted.<tld>/`) so DNS, TCP, TLS, HTTP/2, JS bundles, and session stay hot in RAM.
  - Host-scoped Vinted CDN media/analytics blocking via `Network.setBlockedURLs` while preserving DataDome, reCAPTCHA, Stripe/Adyen, and bank 3DS assets (cleared fail-closed before Pay).
  - Live `Network.responseReceived` monitor catches Vinted `429` and `x-envoy-ratelimited` immediately and enters a persistent fail-closed cooldown.
  - Single-round-trip atomic JS probes (`LISTING_PROBE_JS`, `CHECKOUT_PROBE_JS`, identity-bound `RECONCILE_PROBE_JS`).
- **4 Browser Modes + Control Console Features:**
  1. `open_instant`: Focuses and navigates a warm tab immediately (`< 20 ms`, zero click automation).
  2. `fast_hold`: Multi-tab Auto-Reserve — verifies listing, clicks `Buy now` once, verifies `/checkout`, tracks active held tabs in the Control UI with 1-click **Focus Tab** / **Release & Close**, enforces `max_active_holds`, and auto-reaps expired tabs after `hold_ttl_seconds`.
  3. `prompted_pay`: Prepares checkout, prompts in local Control UI (`http://127.0.0.1:43121`), re-checks checkout for zero drift, claims atomic SQLite CAS token, clicks `Pay` once.
  4. `turbo_auto_pay`: Explicit opt-in (`enable_auto_submit: true` + `PAY` phrase + full caps + live `doctor` Pay proof) enforcing every financial invariant.
  5. **3DS Confirmation UX:** Configurable `browser.three_ds_action` (`focus_tab` / `new_window`), Web Audio chime in the Control UI, automatic disarm + unsettled-payment lock, and detached Chrome lifecycle so 3DS windows stay open.
  6. **7-Day Telemetry Summary Bar:** Live 7-day `FastHold` / `Pay` counts, p50 checkout/pay ms, spend vs daily cap, and per-market `doctor` proof pills.
  7. **Copy-Only Saved Replies & Local Order Export:** Local copy-only reply templates (never auto-sent) plus JSON/CSV local order export and optional HTTPS push to Vinotify Reselling V3.
  8. **Local Control HTTP API & Local MCP Server (`POST /mcp` + `--mcp-stdio`):** Control Magpie v2 from scripts or local AI agents (Claude Code, Codex, Cursor) strictly over loopback with owner-only `0600` bearer token authentication, live runtime limit tuning (`POST /api/limits`), and fail-closed prompt-injection boundaries.

## Fail-Closed Safety Invariants

- **Local-only posture:** Control UI (`127.0.0.1:43121`), webhook receiver (`127.0.0.1:43122`), and Chrome CDP (`127.0.0.1:9222+`) bind strictly to loopback. Chrome ALWAYS launches visible with a dedicated `user-data-dir` (never headless).
- **Owner-only config (`0600`):** Refuses to load Unix config files readable by group/other. Hard code ceilings bound spend and pacing (`max_item_price_minor <= 50000`, `max_checkout_total_minor <= 75000`, `max_daily_spend_minor <= 250000`, `max_daily_count <= 20`, `max_hourly_checkouts <= 60`).
- **27-Market Registry + `doctor` Proof Binding:** Exact HTTPS origins, whole-label matching, hard deny list, and `doctor` proofs bound to `(tool_version, probe_fingerprint, labels_hash)`.
- **Financial & Unsettled-Payment Guards:** Exact sum check (`item + postage + fee === total`), single item ID match, single selected Bank card radio, zero Vinted balance, zero extra checkboxes/switches, zero unknown payment controls, inline `AtomicBool` Panic check, atomic SQLite `BEGIN IMMEDIATE` CAS `claim_pay_click`, identity-bound order confirmation, and automatic disarm/lock while any payment is unsettled.

## Quick Start — Desktop App (No Terminal Needed)

1. **Download Magpie** from the [latest GitHub Release](https://github.com/magpie-items/magpie-v2/releases):
   - **macOS (Apple Silicon M1–M4):** `Magpie-v2.0.0-alpha.8-macos-arm64.dmg` — open the `.dmg` and drag **Magpie** to **Applications**. (Before Apple notarization is added, right-click **Magpie** -> **Open** on the first launch.)
   - **macOS (Intel):** `Magpie-v2.0.0-alpha.8-macos-x86_64.dmg` — open the `.dmg` and drag **Magpie** to **Applications**.
   - **Windows (x64):** `Magpie-v2.0.0-alpha.8-windows-x86_64.zip` — extract and double-click **Magpie.exe**.
2. **Double-click Magpie:**
   - Magpie starts quietly in your macOS menu bar or Windows system tray with no terminal window.
   - On first run, Magpie opens Setup in your browser already unlocked. Paste your Vinotify token, sign in to Vinted in Chrome, run a checkout check, and click **Start Magpie**.
   - On every later visit, your browser stays unlocked automatically via a loopback `HttpOnly; SameSite=Strict` cookie (no API token copying needed).
   - Use the menu-bar / tray icon anytime to **Open Magpie**, **Stop everything** (instant panic stop even when the browser is closed), or **Quit Magpie**.

## Quick Start — CLI & MCP (`v2.0.0-alpha.8`)

### 1. Install `magpie-v2` CLI (SHA-256 verified)

**macOS / Linux:**

```bash
curl -fsSL https://raw.githubusercontent.com/magpie-items/magpie-v2/v2.0.0-alpha.8/scripts/install.sh | MAGPIE_VERSION=v2.0.0-alpha.8 sh
```

**Windows PowerShell:**

```powershell
$env:MAGPIE_VERSION="v2.0.0-alpha.8"; irm https://raw.githubusercontent.com/magpie-items/magpie-v2/v2.0.0-alpha.8/scripts/install.ps1 | iex
```

Or build from source:

```bash
git clone https://github.com/magpie-items/magpie-v2.git
cd magpie-v2
cargo build --release --locked
# Optional: build the zero-CLI desktop tray app too
cargo build --release --locked --features desktop --bin magpie-desktop
```

### 2. Run `magpie-v2` (opens the Browser GUI Setup on first run)

```bash
magpie-v2
```

When `config.json` does not exist, `magpie-v2` opens a local browser setup page on `127.0.0.1` where you paste your Vinotify token (with an opt-in Check token button), save an owner-only `0600` `config.json` with all 27 Vinted markets enabled, sign in to Vinted in Chrome, run a live checkout check, and click **Start Magpie**.

Set per-search max item price, max checkout total, blocked or required title words, and seller filters directly on each synced Vinotify search in the Control UI (no global market picker or global spend/filter setup required).

You can re-open the browser setup wizard anytime with `magpie-v2 --setup`, or use terminal prompts with `magpie-v2 --setup-cli`.

### 3. Next time, start and open the unlocked Control UI in one step

```bash
magpie-v2 --open
```

`--open` launches your browser via an ephemeral `0600` redirect file carrying a single-use 60-second launch code exchanged over loopback `POST /api/session/exchange` (zero tokens on command lines, zero tokens embedded in `GET /` HTML). That exchange also sets a persistent loopback `HttpOnly; SameSite=Strict` cookie paired with your owner-only `0600` `.magpie-v2-api.token` file, so reopening `http://127.0.0.1:43121` stays unlocked across restarts. Pass `--rotate-tokens` to regenerate fresh API and MCP tokens at any time.

### Manual / Advanced CLI Commands

```bash
# Open the browser GUI setup wizard explicitly (or --setup-cli for terminal prompts)
magpie-v2 --setup
magpie-v2 --setup-cli

# Run built-in local synthetic latency benchmark (mock SSE + mock CDP)
magpie-v2 --benchmark --iterations 20

# Validate config permissions, profiles, ceilings, markets, and rules
magpie-v2 --config config.json --check-config

# Sign in to Vinted manually inside a dedicated local Chrome profile
magpie-v2 --config config.json --profile uk-main --login UK

# Run live forced-practice doctor check (presses Buy now once, NEVER presses Pay)
magpie-v2 --config config.json --profile uk-main --doctor "https://www.vinted.co.uk/items/123456789"

# Print ready-to-paste MCP client configuration (generic, claude, cursor, or codex)
magpie-v2 --config config.json --print-mcp-config --mcp-client claude
```

## Local HTTP API & MCP Control

When running, `magpie-v2` exposes both a loopback HTTP API and a Streamable HTTP MCP server on `http://127.0.0.1:43121` with **strictly separated credentials**:

- **Authentication & Credential Isolation:**
  - **Human Control UI & HTTP API (`/api/*`):** Requires the human UI token (`Authorization: Bearer <UI_TOKEN>`, `X-Magpie-UI-Token: <UI_TOKEN>`, or a loopback `HttpOnly; SameSite=Strict` browser session cookie paired with loopback `Origin`, `Sec-Fetch-Site: same-origin`, and `X-Magpie-Requested-With: 1` on `POST` requests). Written atomically to an owner-only (`0600`) file (`.magpie-v2-api.token` beside `storage.db_path`, or `ui.token_file`, or set via `MAGPIE_UI_TOKEN`) and reused across restarts unless `--rotate-tokens` is passed. Unauthenticated `GET /` HTML never embeds any token.
  - **Scoped MCP Endpoint (`POST /mcp`):** Requires a separate scoped MCP token (`Authorization: Bearer <MCP_TOKEN>` or `X-Magpie-MCP-Token: <MCP_TOKEN>`). Written atomically to `.magpie-v2-mcp.token` (`0600`, or `ui.mcp_token_file`, or `MAGPIE_MCP_TOKEN`). An MCP token is strictly rejected (`403 Forbidden`) on every `/api/*` endpoint.
  - Both endpoints enforce strict loopback `Host`, loopback `Origin` (when present), and a 256 KiB body limit.
- **Key HTTP API endpoints (human UI token):**
  - `GET /api/status`, `GET /api/config/public`, `GET /api/searches`, `GET /api/holds`, `GET /api/unsettled`, `GET /api/limits`, `GET /api/telemetry/7d`, `GET /api/latency`, `GET /api/attempts`, `GET /api/events?token=<UI_TOKEN>`, `GET /api/orders/export?format=json|csv`
  - `POST /api/searches/bulk`, `POST /api/searches/{search_id}/rules`, `POST /api/doctor`, `POST /api/open-vinted`, `POST /api/arm`, `POST /api/disarm`, `POST /api/mode`, `POST /api/panic`, `POST /api/panic/clear`, `POST /api/cooldown/clear`, `POST /api/limits`, `POST /api/holds/{attempt_id}/focus`, `POST /api/holds/{attempt_id}/release`
  - Human-UI-only financial endpoints (never exposed via MCP and unreachable with an MCP token): `POST /api/approve/{attempt_id}`, `POST /api/reconcile/{attempt_id}`, `POST /api/orders/push-reselling`
- **Direct `curl` example:**

```bash
UI_TOKEN="$(cat ./.magpie-v2-api.token)"
curl -sS -H "Authorization: Bearer ${UI_TOKEN}" http://127.0.0.1:43121/api/status
curl -sS -X POST -H "Authorization: Bearer ${UI_TOKEN}" -H "Content-Type: application/json" \
  -d '{"max_item_price_minor": 3500, "max_active_holds": 4}' \
  http://127.0.0.1:43121/api/limits
```

- **MCP via `--mcp-stdio` (Claude Code / Codex / Cursor):** Print exact absolute-path config for your client with `magpie-v2 --print-mcp-config --mcp-client claude|cursor|codex`:

```json
{
  "mcpServers": {
    "magpie-v2": {
      "command": "/path/to/magpie-v2",
      "args": ["--config", "/path/to/config.json", "--mcp-stdio"]
    }
  }
}
```

- **MCP via Streamable HTTP (`POST http://127.0.0.1:43121/mcp`):** Supports MCP `2025-06-18` and `2024-11-05` (`initialize`, `tools/list`, `tools/call`, `ping`) with `Authorization: Bearer <MCP_TOKEN>`.
- **Fail-closed MCP boundaries:** `ui.mcp_allow_turbo_arm` defaults to `false` (blocking MCP from arming `turbo_auto_pay`), `magpie_update_limits` can tighten limits or restore up to `config.json` baseline but never exceed `config.json`, and PromptedPay approval, payment reconciliation, and Reselling V3 export are excluded from MCP and blocked by credential scoping.

## Roadmap

- **Dedicated Desktop App Window (Tauri v2):** Wrap the Control UI and Setup UI inside a standalone native desktop window with built-in auto-updates, Apple Developer ID notarization (zero Gatekeeper warning on macOS), and Windows Authenticode installer signing (zero SmartScreen warning on Windows).

## Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./target/release/magpie-v2 --benchmark --iterations 20
```
