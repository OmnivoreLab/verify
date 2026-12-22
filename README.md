# caphub-verify

The `caphub` command-line tool for PB. It signs releases (`caphub sign`) and lets anyone
check them independently (`caphub verify`). The watcher is `caphub watch` (crate `crates/caphub-watch`).

## Role in the trust model

`caphub verify` lets you check, without trusting the operator, three things: the public release
log is an unbroken, correctly signed chain; the live signing box proves (by attestation, with your
own nonce) that it runs the activated release; and every certificate logged for the keys host
carries an attested box key.

## Quick start

Builds and tests run in a pinned Rust container through `scripts/cargo.sh` (it needs Docker):

```
scripts/cargo.sh build --release -p caphub
scripts/cargo.sh test --workspace
```

## Verify it yourself

Plain `caphub verify` is the check anyone can run. It needs no arguments and no credentials:

```
caphub verify
```

It checks, in order: the public release log, the live box, then the certificate logs, and prints
one summary. The log it checks is built into the tool:

- Built-in trust root: the `--log dev` release log is pinned to the SHA-256 of its entry 1,
  `f1402fc97f2adecbdf446f69bb8ccf0ec60003acd2c45a2d70732ae51b0f59b9` (starts `f1402fc9`).
  `--log prod` has no pinned root.
- The log is fetched anonymously over HTTPS and checked against the entry checksums, then cached.
- A log that is shorter than, or different from, your last fetch is refused.
- If the certificate step cannot run, the result is never OK.

Options of plain `caphub verify`: `--log dev|prod` (default `dev`), `--mirror <dir>` (use a
local copy of the log instead of fetching), `--cache-dir <dir>`, `--host <name>` (default
`keys.capcore.dev`), `--ct-endpoint <url>` (default `https://crt.sh`; only the host name is sent),
`--timeout-secs <n>` (default 30).

Exit codes: 0 verified, 1 refused, 2 could not run, 3 alarm or gap, 5 OK with only no-op alarms
(junk objects any uploader could write), 6 this caphub is too old: the release log holds a validly
signed entry it cannot read, so it knows nothing after it. Only 0 is a pass for a script.

### Subcommands

Each runs one check on its own. Release, box, file and cert take `--mirror <dir>` (a local copy of
the release-log bucket) and `--trust-root <64 hex>` (the pinned entry-1 hash).

| Command | What it checks |
| --- | --- |
| `caphub verify release` | The release log: numbering, hash chain, signatures, thresholds. `--json`, `--pcr0-allow-out <file>`. |
| `caphub verify rebuild` | A reproducible build's manifest against a release entry. `--log prod\|dev`, `--manifest <file>`, `--release-seq <n>`. |
| `caphub verify box` | Live attestation of the box with your own nonce. `--host`, `--port`, `--connect-to`, `--json`. |
| `caphub verify file` | The box's signature on a stored identity, key or rule-book file. `--kind`, `--file`, `--attestation`, `--stored-at`. |
| `caphub verify cert` | Public certificate logs for the keys host. `--host`, `--attestation`, `--ct-dir <dir>` or `--ct-endpoint <url>`. |
| `caphub verify stream` | A downloaded ledger stream. `--dir`, `--stream`, `--env` or `--root-key-pin-file` (the ledger root-key pin read from a file instead of the built-in one; always reported as not checked), optional `--attestation`. |

`verify stream` never exits 0 until the on-chain anchor is read: exit 4 means everything that can
be checked offline verified. Run `caphub verify <subcommand> --help` for every flag.

## Layout

- `crates/caphub`: the `caphub` binary; wires the subcommands.
- `crates/caphub-verify`: `caphub verify` (release log, box, certificates, files, ledger streams).
- `crates/caphub-release`: `caphub sign` (keys, genesis, drafts, threshold signatures, publishing).
- `crates/caphub-s3`: S3 access used by the other crates.
- `crates/caphub-watch`: the watcher; the alarm list is in `crates/caphub-watch/ALARMS.md`.
- `scripts/`: pinned-toolchain wrappers (`cargo.sh`) and repo checks.
- `ci/`, `.github/`: CI configuration and tooling.

## Licence

Apache-2.0. See [LICENSE](LICENSE).

## Security

Report vulnerabilities privately via this repository's Security tab, then Report a vulnerability.
See `SECURITY.md`.
