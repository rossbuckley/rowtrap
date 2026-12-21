# STRIDE ci-gate — Security (CISO Fast-Pass)

One page. Every claim below is verifiable in the source in this repo.

## Data flow

- **Zero network egress during CI runs.** The binary makes no outbound
  connections of its own: no telemetry, no analytics, no licence
  phone-home, no update checks. It runs entirely inside your GitHub
  Actions runner and works offline (the action's only download is the
  prebuilt binary itself, checksum-verified against the release
  `.sha256`; or build from source instead).
- **Zero third-party subprocessors. No DPA required.** Your queries,
  schemas, test data and reports never leave your runner. There is no
  STRIDE cloud, account, or dashboard to send them to.
- **Passive, read-only tap, CI only.** ci-gate sits between your test
  suite and your test PostgreSQL as a passive pgwire audit tap. It
  observes wire traffic; it does not modify queries in gate mode and
  it never touches production databases — it only ever sees what your
  CI tests connect to.

## Licensing

- **Offline Ed25519 verification.** Licence keys (`stride1.…` tokens)
  are verified cryptographically inside the binary against an embedded
  public key. No licence server, nothing to phone home to, nothing to
  go down.
- **`STRIDE_LICENSE_KEY` is stripped from the child test environment**,
  so your test code (and anything it runs) never sees the key.
- Free for local runs and public repositories; a key with the
  `ci_gate` feature is required on private CI repositories. Forged,
  tampered or expired keys are rejected (exit 3).

## Auditability

- **Apache-2.0 Rust source, all of it, in this repo** — including the
  licence verification. Read it, build it yourself, pin a commit SHA
  instead of a tag if your policy requires it.
- Release binaries are built by the public GitHub Actions workflow in
  `.github/workflows/release.yml` and published with SHA-256 checksums.

## Support

Async email, best effort, no SLA: ross.buckley@icloud.com.
Security reports to the same address, please.
