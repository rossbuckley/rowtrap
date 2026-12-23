# Rowtrap ci-gate: security

One page. Every claim below can be checked in this repository's source.

## Data flow

- **Rowtrap makes no outbound network requests.** `ci-gate` opens connections to one place: the
  PostgreSQL server you pass as `upstream`. It has no telemetry, analytics, licence server or
  update check. The GitHub Action downloads one thing, the Rowtrap release itself, unless you
  supply your own binary with `rowtrap-bin`.
- **Values are removed from SQL before it is recorded.** In `ci-gate` and `audit`, string literals
  become `'?'`, numbers become `?`, and comments are removed. This applies to the console output
  and to the Markdown, JSON, JUnit and HTML reports. `--show-sql-literals` turns it off for local
  debugging. The action has no input for it.
- **Call sites are read from SQL comments.** If a comment names one, the reports show it. Rowtrap
  reads nine keys, such as `controller`, `route`, `file` and `line`, and drops everything else in
  the comment, trace ids included. Values that look like ids, tokens or email addresses are dropped
  or replaced by `:id`, and home folders are cut from paths. It can't recognise every sensitive
  value, so don't put one in those keys.
- **What is still visible.** Reports contain table, column and constraint names, the shape of the
  flagged queries, and the test command you configured. Your tests' own output is passed through
  unchanged: Rowtrap does not filter it.
- **A baseline file holds no values either.** The file that `--write-baseline` creates for you to commit has
  table and column names and SQL with every literal and parameter as `?`, whatever the other options
  are. It has no comments, row counts, times or local paths.
- **GitHub stores what a workflow prints.** Job logs and the job summary, which includes the
  Rowtrap report, are kept by GitHub under your repository's settings. **On a public repository
  anyone can read them.** The other report files stay on the runner unless you upload them.
- **It watches; it does not change.** `ci-gate` forwards your tests' queries unmodified and issues
  none of its own. It is meant for CI databases. Point it only at a database your tests may write to.

## Licence key

- Keys (`stride1.…`) are verified offline against an Ed25519 public key embedded in the binary.
  That key cannot be replaced at runtime. Forged, tampered or expired keys exit `3`.
- `ROWTRAP_LICENSE_KEY` is removed from your test command's environment. **That is tidiness, not
  isolation:** a process running as the same user can inspect other processes, for example through
  `/proc` on Linux. If you run untrusted code in CI, assume it can read any secret given to that job.

## The gate and untrusted code

- While tests run, Rowtrap's local metrics port is read-only: test code cannot reset the counters or
  switch detection off through it.
- Rowtrap finds accidental mistakes. It is not a sandbox. Someone who can edit the tests or the
  workflow can avoid it, for example by connecting to the database directly.

## Verifying what you run

- **Source:** everything is in this repository under Apache-2.0, licence check included.
- **Checksum:** the action compares the binary's SHA-256 with the one published in the same
  release. If the checksum is missing or different, the step fails.
- **Build provenance:** releases from v1.1.1 on are attested by the public workflow in
  `.github/workflows/release.yml`. This proves which commit and workflow built the file:

  ```bash
  gh attestation verify rowtrap-linux-x86_64.tar.gz --repo rossbuckley/rowtrap
  ```

  Releases before v1.4.0 were built when this repository was called `stride`. Their file names start
  with `stride`, and they verify with `--owner rossbuckley` in place of `--repo rossbuckley/rowtrap`.

  The macOS binary (`rowtrap-macos-arm64.tar.gz`) is attested the same way, from v1.1.2 on. Its code
  signature is ad-hoc: it says nothing about who built it, so rely on the attestation.

- **Pinning:** a commit SHA pins the action's code, not the binary it downloads. The checksum comes
  from the same release as the binary, so it catches corruption, not a replaced release. For a
  fully fixed input, verify the binary once with the command above, store it yourself, and pass its
  path as `rowtrap-bin`.

## Reporting a problem

Email ross.buckley@icloud.com. Support is best effort, with no SLA.
