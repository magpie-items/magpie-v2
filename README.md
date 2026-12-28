# Magpie v2 (`magpie-v2`)

Independent open-source Rust purchasing companion for Vinted feeds (`https://github.com/magpie-items/magpie-v2`), speaking raw Chrome DevTools Protocol (CDP) over WebSockets with zero Playwright and zero Node.js overhead.

> **Disclaimer & Account Safety Notice:** Magpie v2 is an independent open-source project running 100% locally on your own device. It is not affiliated with or endorsed by Vinted. Browser automation may violate Vinted policies or trigger rate limits, verification challenges, or account restrictions. Magpie NEVER creates, warms, hosts, or sells Vinted accounts, and NEVER exports cookies, storage, passwords, or payment card fields.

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

## Fail-Closed Safety Invariants

- **Local-only posture:** Control UI (`127.0.0.1:43121`), webhook receiver (`127.0.0.1:43122`), and Chrome CDP (`127.0.0.1:9222+`) bind strictly to loopback. Chrome ALWAYS launches visible with a dedicated `user-data-dir` (never headless).
- **Owner-only config (`0600`):** Refuses to load Unix config files readable by group/other. Hard code ceilings bound spend and pacing (`max_item_price_minor <= 50000`, `max_checkout_total_minor <= 75000`, `max_daily_spend_minor <= 250000`, `max_daily_count <= 20`, `max_hourly_checkouts <= 60`).
- **27-Market Registry + `doctor` Proof Binding:** Exact HTTPS origins, whole-label matching, hard deny list, and `doctor` proofs bound to `(tool_version, probe_fingerprint, labels_hash)`.
- **Financial & Unsettled-Payment Guards:** Exact sum check (`item + postage + fee === total`), single item ID match, single selected Bank card radio, zero Vinted balance, zero extra checkboxes/switches, zero unknown payment controls, inline `AtomicBool` Panic check, atomic SQLite `BEGIN IMMEDIATE` CAS `claim_pay_click`, identity-bound order confirmation, and automatic disarm/lock while any payment is unsettled.

## Quick Start

```bash
git clone https://github.com/magpie-items/magpie-v2.git
cd magpie-v2

# Build optimized release binary
cargo build --release

# Run built-in local synthetic latency benchmark (mock SSE + mock CDP)
./target/release/magpie-v2 --benchmark --iterations 20

# Create owner-only config (0600)
cp config.example.json config.json
chmod 600 config.json
export MAGPIE_FEED_TOKEN="your-vinotify-integration-token"

# Validate config permissions, profiles, ceilings, markets, and rules
./target/release/magpie-v2 --config config.json --check-config

# Sign in to Vinted manually inside your dedicated local Chrome profile
./target/release/magpie-v2 --config config.json --profile uk-main --login UK

# Run live forced-practice doctor check (presses Buy now once, NEVER presses Pay)
./target/release/magpie-v2 --config config.json --profile uk-main --doctor "https://www.vinted.co.uk/items/123456789"

# Start companion and open local Control Console at http://127.0.0.1:43121
./target/release/magpie-v2 --config config.json --profile uk-main
```

## Verification

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./target/release/magpie-v2 --benchmark --iterations 20
```
