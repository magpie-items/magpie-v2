# Security Policy

## Security Model

Magpie v2 is designed around a **fail-closed, 100% local-only** security architecture. Any ambiguous configuration, permission, browser, or payment state halts automated action rather than guessing or degrading safety checks.

### Local-Only Execution & Zero Telemetry

- **100% local execution:** Magpie runs entirely on the user's local machine.
- **Zero telemetry and no phone-home:** Magpie does not send analytics, crash reports, heartbeat pings, or usage data to any remote server.
- **Loopback-only bindings:** All local listeners and browser control connections are strictly restricted to loopback (`127.0.0.1`):
  - Local Control UI, HTTP API & MCP (`POST /mcp`): `127.0.0.1:43121`
  - Local webhook receiver: `127.0.0.1:43122`
  - Chrome DevTools Protocol (CDP): `127.0.0.1:9222+`

### Local API & MCP Safety Boundaries

- **Separate scoped `0600` credentials & DNS-rebinding/CSRF protection:** Human Control UI / HTTP API endpoints (`/api/*`) and the local MCP server (`POST /mcp`) use **separate** 256-bit credentials (`.magpie-v2-api.token` vs `.magpie-v2-mcp.token`). An MCP token is rejected (`403 Forbidden`) on all `/api/*` endpoints. Unauthenticated `GET /` HTML never embeds any secret token. Browser sessions unlock via a single-use launch code exchanged over loopback `POST /api/session/exchange`, which sets an `HttpOnly; SameSite=Strict` session cookie. Every request enforces strict loopback `Host`, loopback `Origin` (when present), a 256 KiB body cap, and constant-time token comparison; cookie-authenticated `POST` requests additionally require loopback `Origin`, `Sec-Fetch-Site: same-origin` (when present), and `X-Magpie-Requested-With: 1`. Token files refuse symlinks, loose permissions, and sensitive path collisions, are created atomically with `0600` permissions, persist across restarts so local browser sessions stay unlocked, and can be rotated anytime with `--rotate-tokens`.
- **Exclusive DB runtime lock & `synchronous=FULL` ledger durability:** Startup acquires an exclusive OS-level lock (`<db_path>.lock`) before crash recovery so a second invocation cannot mutate an active `pay_claimed` attempt. SQLite runs in WAL mode with `PRAGMA synchronous = FULL` for power-loss durability.
- **Profile-verified Chrome attachment & doctor proof binding:** Attaching to an existing Chrome debugger verifies `<user_data_dir>/DevToolsActivePort` matches the active debugger session, and `doctor` proofs are bound per `(profile, market)`.
- **Prompt-injection & financial-action isolation for MCP:**
  - Human-only financial and safety-reset operations (`POST /api/approve/{attempt_id}`, `POST /api/reconcile/{attempt_id}`, `POST /api/orders/push-reselling`, `POST /api/panic/clear`, and `POST /api/cooldown/clear`) are excluded from MCP AND blocked at HTTP authorization for MCP tokens. An AI agent can trigger `magpie_panic_stop` or `magpie_disarm`, but cannot cancel a human stop or 429 cooldown.
  - `ui.mcp_allow_turbo_arm` defaults to `false`, preventing MCP clients from selecting or arming `turbo_auto_pay` unless explicitly opted in alongside `purchase.enable_auto_submit = true` and the `"PAY"` confirmation phrase.
  - `magpie_update_limits` can tighten safety caps or restore them up to the startup `config.json` baseline (while disarmed and with 0 unsettled payments), and can **never** raise limits above the startup `config.json` baseline.
  - Listing titles, URLs, and seller strings returned via MCP are stripped of control and Unicode bidirectional override characters and paired with an explicit untrusted-data notice.
  - The `--mcp-stdio` bridge enforces loopback-only `http://` URLs with explicit port and `/mcp` path, disables HTTP redirects and proxy environment overrides, sends `MCP-Protocol-Version`, and caps stdin frames at 256 KiB.

### Configuration & Browser Data Protection

- **Owner-only `0600` config enforcement:** Configuration files containing local secrets or API credentials must be owner-readable/writable only (`0600` on Unix) and non-symlink regular files. Startup fails closed if permissions are overly broad. On Windows, store `config.json`, token files, and the Chrome profile inside user-private directories (such as `%LOCALAPPDATA%` or `%USERPROFILE%`), because Unix mode bits are not enforced on Windows NTFS ACLs.
- **Visible-only Chrome & local CDP port boundary:** Magpie attaches only to visible Chrome windows and refuses headless browser execution. Note that Chrome's loopback DevTools port (`127.0.0.1:9222+`) has no per-user authentication; do not run Magpie on shared multi-user machines where untrusted OS users can connect to loopback ports.
- **No credential or session exfiltration:** Magpie never extracts, exports, or transmits browser cookies, `localStorage`/`sessionStorage`, saved passwords, or payment card details.

### Fail-Closed Financial & Execution Invariants

- **Hard spend and pacing ceilings:** Per-item, per-currency daily spend (resetting at `00:00 UTC`), global daily order count, and request/action pacing ceilings are strictly enforced before any purchase action executes.
- **Atomic SQLite CAS click-once pay guard:** Payment trigger transitions use an atomic SQLite compare-and-swap (CAS) guard so a checkout payment button can be clicked at most once per guarded transaction.
- **Unsettled-payment lock:** If a payment attempt enters an unsettled or ambiguous completion state, Magpie engages a persistent lock that blocks further payment execution until the state is reconciled.

### Strict Operational Boundaries

- **Multi-profile local runner hard rule:** Multi-profile support connects **only** to local Chrome profiles owned and operated directly by the user. Magpie **never** creates, warms, hosts, or sells Vinted accounts.
- **Saved reply templates are local copy-only:** Reply templates exist solely for local clipboard copying by the user. Magpie **never** sends Vinted messages automatically.
- **Optional Reselling V3 order export:** When explicitly enabled and configured by the user, the optional Reselling V3 order export transmits **only order metadata** over HTTPS to the user-configured Vinotify endpoint. It never includes cookies, session tokens, or payment fields.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `2.x`   | Yes       |

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Instead, report suspected vulnerabilities privately using **GitHub Security Advisories**:

- Repository: `https://github.com/magpie-items/magpie-v2`
- Private reporting: `https://github.com/magpie-items/magpie-v2/security/advisories/new`

When submitting a report, please include:

1. A clear description of the vulnerability and which invariant or boundary is affected.
2. Minimal steps to reproduce (or a proof-of-concept).
3. Affected commit or release version and platform details.
4. Any suggested remediation or mitigation, if known.

We will acknowledge receipt and work with you to validate, fix, and coordinate disclosure before details are published.
