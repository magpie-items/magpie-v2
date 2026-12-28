# Security Policy

## Security Model

Magpie v2 is designed around a **fail-closed, 100% local-only** security architecture. Any ambiguous configuration, permission, browser, or payment state halts automated action rather than guessing or degrading safety checks.

### Local-Only Execution & Zero Telemetry

- **100% local execution:** Magpie runs entirely on the user's local machine.
- **Zero telemetry and no phone-home:** Magpie does not send analytics, crash reports, heartbeat pings, or usage data to any remote server.
- **Loopback-only bindings:** All local listeners and browser control connections are strictly restricted to loopback (`127.0.0.1`):
  - Local Control UI: `127.0.0.1:43121`
  - Local webhook receiver: `127.0.0.1:43122`
  - Chrome DevTools Protocol (CDP): `127.0.0.1:9222+`

### Configuration & Browser Data Protection

- **Owner-only `0600` config enforcement:** Configuration files containing local secrets or API credentials must be owner-readable/writable only (`0600` on Unix). Startup fails closed if permissions are overly broad.
- **Visible-only Chrome:** Magpie attaches only to visible Chrome windows and refuses headless browser execution.
- **No credential or session exfiltration:** Magpie never extracts, exports, or transmits browser cookies, `localStorage`/`sessionStorage`, saved passwords, or payment card details.

### Fail-Closed Financial & Execution Invariants

- **Hard spend and pacing ceilings:** Per-item, rolling spend, and request/action pacing ceilings are strictly enforced before any purchase action executes.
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
