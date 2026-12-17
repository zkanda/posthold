# Working on Posthold

Posthold is one Rust binary that turns a fresh Debian 13 server into a mail
host: Stalwart for mail, Knot for DNS, `posthold serve` on ports 443 and 80.

Read `docs/design.md` before changing behavior. The README is for operators.

## Principles

### One source of truth

- `/etc/posthold/posthold.toml` is the desired state.
- `apply` makes the system match it. It is idempotent: a second run prints
  only `apply: done`.
- `check` reports drift. It never changes anything.
- The CLI and the panel edit the same file and run the same `apply`.

### End-to-end typing

- **Parse at the boundary.** Input becomes a type that cannot hold an invalid
  value (`Fqdn`, `PublicIpv4`, `RecordName`, `TxtValue`, `S3Endpoint`, ...).
  Raw strings do not travel inward.
- **Stalwart through its own types.** The registry crate is pinned to
  Stalwart's release tag. `check`'s `types:` lines show fields it doesn't know.
- **One renderer per format.** Each external format is written and read in
  exactly one place:
  - `knot::Rdata`: record data to `knotc` arguments and to Knot's text
  - `web::routes(&Config)`: the routing table for `apply`, `check` and `serve`
  - `KnotConf::render`: `knot.conf`
  - `Knot::read`: Knot's zone text
  - `stalwart::id` and `id_str`: Stalwart's registry ids
  - `apply::own_records`: the records Posthold publishes for itself
  - `apply::stalwart_intended`: the records Stalwart publishes
- **Typed state files.** Files Posthold keeps for itself hold serde values,
  not tuples of strings.
- **Typed results.** `check` builds a `findings::Report`. The CLI prints it,
  the nightly mail and the panel read it; nothing parses printed lines.

### One way of doing things

- **One code path per action.**
  - Every zone change goes through one `Knot::edit` transaction.
  - Every Stalwart call goes through `stalwart.rs`.
  - Every certificate order goes through `acme.rs`.
  - Everything the panel changes goes through the queue (`panel.rs`), which
    root runs; `posthold serve` itself holds no privileges.
- **One writer per DNS record.** The table in `docs/design.md` says who owns
  which records. Posthold never replaces an RRset that another writer shares:
  custom records are added and removed one value at a time.
- **No duplicate options.** No setting or command does what another one
  already does. To add a new way, remove the old one in the same change.
- **No second copies.** Don't add a cache, a mirror file or a hand-written
  struct for something the system already holds (Knot's journal, Stalwart's
  registry, `posthold.toml`).

## Code

```bash
mise x rust@stable -- cargo build --release
mise x rust@stable -- cargo test
mise x rust@stable -- cargo clippy --all-targets
mise x rust@stable -- cargo fmt
mise x rust@stable aqua:EmbarkStudios/cargo-deny@latest -- cargo-deny check
```

- CI (`.github/workflows/ci.yml`) runs all of these on every pull request.
- Clippy has no warnings; keep it at none. Lint policy lives in `[lints]`
  in `Cargo.toml`; `unsafe` is forbidden.
- `cargo deny check` (`deny.toml`) refuses known advisories, licenses that
  don't combine with AGPL-3.0, and git sources other than Stalwart.
- `cargo fmt` before each commit (`rustfmt.toml`: 140 columns). The release
  workflow refuses unformatted code.
- rustls runs on aws-lc-rs everywhere; `main()` installs the provider first.
- No Python in the product. `tests/make_miab_fixture.py` is test tooling only.

## User-facing text

- Plain and short; one idea per line.
- `check` lines start with `ok`, `FAIL`, `warn`, `wait` or `info`, followed by
  `component:`.
- `apply` prints what it changed, and nothing for what was already right.

## Testing

- **Unit tests** cover parsing and rendering.
- **The test bed** (`tests/bed/`, rootless podman) runs install, apply, check,
  backup and restore end to end. It has fake DNS, Pebble for ACME and moto
  for S3. Run it for anything that touches Knot, Stalwart, ACME, systemd or
  the firewall. See `tests/bed/README.md`.
- **The real server** is last. Run a dev build there read-only (`check`), then
  delete it. `apply` runs only from a released binary.

## Workflow

- One branch per change.
- Commit, open a PR and merge only when asked.
- Commit messages end with a `Co-Authored-By:` line.
- No model identifiers in repository files.
- `docs/design.md` is the working copy of the design: update it in the same
  PR as the code it describes.
- A release is a version-bump PR, then a `vX.Y.Z` tag that matches
  `Cargo.toml`. The workflow takes 12–16 minutes.

## The server: mail.posthold.org

- **Registrar:** never change anything at Porkbun.
- **DNSSEC keys:** keep `/var/lib/knot`; new keys break the published DS.
- **Generated files:** don't hand-edit them. Change `posthold.toml`, then run
  `apply`.
- **Failures:** don't work around them; record the exact error.
- **Firewall:** keep it closed. Never open 8080 or 8443.
- **Secrets:** never print the admin password, TSIG keys, the backup password,
  S3 keys or private keys.
- **Test mail:** only to addresses the user gives.
- **Destructive actions:** ask first, and before a reboot.
