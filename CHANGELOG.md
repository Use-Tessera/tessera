# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- Share files and DKG round-2 packages are sealed with `argon2` 0.6 and
  `chacha20poly1305` 0.11, and randomness comes from `getrandom` 0.4. The
  formats and parameters are unchanged: share files written by earlier releases
  open as before, which `tests/share_compat.rs` checks against shares sealed by
  v0.2.0.

## [0.3.0] - 2026-12-04

### Added

- SEP-10 web authentication. A `[[sep10]]` policy entry (`home_domain`,
  `signing_key`, optional `web_auth_domain`) lets the group log in to that
  server. Signers recognise a challenge by its sequence number 0, which can
  never execute on chain. They sign it only after every client-side SEP-10
  check: the listed server's own signature, its home domain, time bounds,
  `manage_data` only, and the group acting in the first operation alone.
  `Policy::evaluate_envelope` is the new entry point; the signer, `tessera
  check` and the browser policy checker use it.

### Fixed

- The README listed SEP-10 among the places a Tessera key works, but signers
  refused every challenge, because its source is the server's account. They now
  sign challenges from servers the policy lists.

### Security

- Distributed key generation's X25519 key exchange moved to `x25519-dalek` 3,
  on the fixed `curve25519-dalek` 5.1.0 (RUSTSEC-2026-0620, wrong results from
  the AVX-512 backend). `frost-ed25519` 3.0.0 still pins `curve25519-dalek`
  4.1.3, whose AVX-512 backend is nightly-only and never built here; `deny.toml`
  records why and when to drop the exception. Existing shares and DKG
  transcripts are unaffected: X25519 keys keep their 32-byte encoding.

### Changed

- Dependency updates, including `rcgen` 0.14 for the mutual-TLS test
  certificates and `wasm-bindgen` for the browser policy checker.

## [0.2.0] - 2026-10-27

### Added

- Hourly limits: `per_hour` on `[[asset]]` and `[[token]]` caps the trailing
  hour as well as the trailing day, so a compromised application or agent
  can't spend the day's budget in minutes. It is refused at load if it is
  above `per_day`, where it could never apply.
- Mutual TLS for `tessera-signer`: with `[tls]` in `signer.toml` (certificate,
  key and client CA, all PEM) the signer serves HTTPS and accepts only clients
  whose certificate chains to the CA, with the bearer token still required.
  rustls with the `ring` provider.
- `tessera-wasm` (`bindings/wasm`): the signing policy for JavaScript.
  `check()` judges a base64 transaction envelope or Soroban authorization
  entry against a `policy.toml`; `samples()` builds example inputs.
- A [policy checker](https://use-tessera.github.io/tessera/) on GitHub Pages,
  running the signer's own policy code in the browser.

### Changed

- `Policy::evaluate` and `evaluate_auth` take `spent(asset, window)` instead
  of `spent_today(asset)`, with `window` either `tessera_policy::DAY` or
  `HOUR` in seconds. `SpendLedger::spent_within` answers it.
- axum-server 0.8, which drops the unmaintained `rustls-pemfile`.

### Security

- Updated rustls, rustls-webpki and tokio past seven RustSec advisories
  (RUSTSEC-2026-0346 to -0349, -0381, -0382 and -0386).

## [0.1.1] - 2026-10-07

### Fixed

- Release packaging: only the archives are uploaded, checksummed and attached;
  0.1.0's publish step tripped over the staging folders.

## [0.1.0] - 2026-10-07

### Added

- `tessera-core`: FROST(Ed25519) threshold signing bound to Stellar
  transaction hashes and Soroban authorization payloads, the
  `tessera/signer/v1` wire types, and share files sealed with Argon2id and
  XChaCha20-Poly1305.
- Distributed key generation (`tessera dkg`) over an untrusted relay:
  round-2 packages are encrypted to each recipient, and a round-1 fingerprint
  compared out of band catches substituted messages.
- Proactive share refresh (`tessera dkg start --refresh`), which keeps the
  account, retires old shares, and can drop participants.
- `tessera-policy`: deny-by-default policies over decoded transactions and
  whole authorization invocation trees, with per-asset and SEP-41 token limits
  per transaction and per day, destination allowlists and validity bounds.
- `tessera-signer`: one share behind a policy-enforcing HTTP API, with
  single-use nonces, a durable spend ledger, a decision log, request limits,
  Prometheus metrics, and optionally its own RPC for the latest ledger.
- `tessera` CLI: `dkg`, `keygen` (development dealer), `inspect`, `check`
  (transactions, or authorization entries with `--latest-ledger`) and `share`.
- A recorded 2-of-3 transcript, replayed by tessera-coordinator's tests.
- Container image for the signer, and release binaries for Linux, macOS and
  Windows.

[Unreleased]: https://github.com/Use-Tessera/tessera/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/Use-Tessera/tessera/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/Use-Tessera/tessera/compare/v0.1.1...v0.2.0
[0.1.1]: https://github.com/Use-Tessera/tessera/compare/v0.1.0...v0.1.1
[0.1.0]: https://github.com/Use-Tessera/tessera/releases/tag/v0.1.0
