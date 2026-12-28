# Contributing to Magpie v2

Thank you for your interest in contributing to Magpie v2! Please read this guide and [SECURITY.md](SECURITY.md) before opening an issue or pull request.

## Development Prerequisites

- **Rust toolchain:** Stable Rust toolchain (Edition 2021) installed via [rustup](https://rustup.rs/).
- **Components:** `clippy` (required by CI) and `rustfmt` (recommended):
  ```bash
  rustup component add clippy rustfmt
  ```

## Local Verification

Before submitting a pull request, run the full local verification suite and ensure all checks pass with zero warnings:

```bash
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --release
./target/release/magpie-v2 --benchmark --iterations 10
```

If your change affects latency-sensitive paths (SSE ingestion, matching, or CDP dispatch), include `--benchmark` output before and after your change in the pull request description.

## Welcome Contributions

We welcome focused, well-tested pull requests including:

- Bug fixes with regression tests.
- Latency, parsing, and reliability improvements that preserve fail-closed behavior.
- Additional unit and integration test coverage for financial guards, config validation, and CDP state handling.
- Local Control UI usability and accessibility improvements (strictly loopback-only).
- Documentation, platform compatibility, and developer ergonomics improvements.

## Strict Out-of-Scope Boundaries

Magpie v2 enforces hard security and ethical boundaries. Pull requests that introduce or enable any of the following are **strictly out of scope and will be rejected**:

- **Account creation, warming, hosting, or selling:** Multi-profile tooling must only connect to local Chrome profiles owned by the user.
- **Proxy pooling or proxy rotation:** No residential/datacenter proxy pools, proxy rotators, or anti-attribution networking layers.
- **CAPTCHA or 3DS bypasses:** No automated CAPTCHA solving, challenge evasion, or 3-D Secure (3DS) bypass mechanisms.
- **Headless buying:** Chrome checkout execution must remain visible-only; headless purchasing is forbidden.
- **Cookie or browser storage extraction:** No reading, exporting, syncing, or transmitting browser cookies, `localStorage`/`sessionStorage`, passwords, or payment card fields.
- **Weakening or removing safety guards:** No flags, overrides, or refactors that remove or bypass hard spend ceilings, pacing limits, the atomic SQLite CAS click-once pay guard, the unsettled-payment lock, loopback-only bindings, or `0600` config permission checks.
- **Automated messaging:** Saved reply templates must remain local copy-only; automated Vinted message sending is out of scope.

## Pull Request Process

1. Keep pull requests focused on a single concern.
2. Add or update tests covering your changes.
3. Verify `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo build --release`, and `./target/release/magpie-v2 --benchmark --iterations 10`.
4. Confirm your changes preserve all invariants documented in [SECURITY.md](SECURITY.md).

## License

By contributing to Magpie v2, you agree that your contributions will be licensed under the [MIT License](LICENSE).
