# Working on Posthold

Posthold is one Rust binary that turns a fresh Debian 13 server into a mail
host: Stalwart for mail, Knot for DNS, nginx on ports 443 and 80 in front of
Stalwart, the websites and the panel (`posthold panel`).

Read `docs/design.md` before changing behavior. The README is for people
deciding whether to use Posthold; `docs/guide.md` is for operators. Update the
guide in the same PR as the behavior it describes.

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
  - `web::routes(&Config)`: the routing table for `apply`, `check` and `nginx.conf`
  - `NginxConf::render`: `nginx.conf`, the whole file
  - `KnotConf::render`: `knot.conf`
  - `units::Unit::render`: the systemd units Posthold writes
  - `Knot::observe` and `Zone::parse`: Knot's zone text
  - `stalwart::id` and `id_str`: Stalwart's registry ids
  - `apply::own_records` (`src/apply/zone.rs`): the records Posthold publishes for itself
  - `stalwart_intended` (`src/apply/dns_records.rs`): the records Stalwart publishes
  - `sshsig::verify`: SSH signatures over releases
- **Typed state files.** Files Posthold keeps for itself hold serde values,
  not tuples of strings.
- **Typed results.** `check` builds a `findings::Report`. The CLI prints it,
  the nightly mail and the panel read it; nothing parses printed lines.

### One way of doing things

- **One code path per action.**
  - Every zone change goes through one `Knot::edit` transaction.
  - Every Stalwart call goes through `stalwart.rs` and its submodules.
  - Every certificate order goes through `acme.rs`.
  - Everything the panel changes on the server goes through the queue
    (`panel.rs`), which root runs; `posthold panel` itself runs as the
    unprivileged `posthold-web` user, with no capabilities and no ports.
    Its one record of its own, the sign-outs, it writes itself.
- **One writer per DNS record.** The table in `docs/design.md` says who owns
  which records. Posthold never replaces an RRset that another writer shares:
  custom records are added and removed one value at a time.
- **Apply and check side by side.** Each part in `src/apply/` keeps one
  thing, with its apply and its check in the same file. A new thing Posthold
  keeps gets both.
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

## Code map

- `src/main.rs`: the command line
- `src/install.rs`: the install steps and Stalwart bootstrap
- `src/apply.rs`: `apply` and `check`, as loops over the parts in `src/apply/`:
  `host`, `zone` (Knot), `mail` (Stalwart), `dns_records`, `sites`, `backups`
- `src/config.rs`: `Config`, the typed `posthold.toml`
- `src/desired.rs`: the zones, nameservers and routes compiled from a validated configuration
- `src/services.rs`: network endpoints shared by listeners, probes and firewall rules
- `src/changes.rs`: typed apply events for the CLI and root queue
- `src/findings.rs`: `check`'s typed results, for the CLI, the nightly mail and the panel
- `src/report.rs`: `posthold report`, the nightly status mail
- `src/stalwart.rs`: JMAP registry client over Stalwart's own `registry` crate (tag v1.4.0), and `posthold unblock`
- `src/knot.rs`: typed `knot.conf` and control-socket record transactions
- `src/records.rs`: custom DNS records, the `[[record]]` tables
- `src/dns.rs`: a minimal DNS client for install's and `check`'s lookups
- `src/blocklist.rs`: `check`'s blocklist lookups
- `src/firewall.rs`: the nftables ruleset
- `src/ssh.rs`: whether sshd accepts passwords, and turning them off
- `src/system.rs`: checked wrappers around commands, files and services
- `src/units.rs`: the systemd units Posthold writes, their names, and `is_active` / `is_enabled`
- `src/release.rs`, `src/paths.rs`: pinned versions, the release signing key and the fixed file layout
- `src/upgrade.rs`: `posthold upgrade`
- `src/sshsig.rs`: checks release signatures (`ssh-keygen -Y sign`)
- `src/backup.rs`: `backup`, `backup setup` and `restore`
- `src/http.rs`: what the HTTP clients share: the system's root certificates, statuses as answers
- `src/s3.rs`: the bucket's object lock, lifecycle and retention calls
- `src/rustic_s3.rs`: the off-site repository's storage: S3 through OpenDAL, with only S3 compiled in
- `src/web.rs`: `Routes`, the typed table of which name goes where on port 443
- `src/nginx.rs`: `NginxConf`, the typed `nginx.conf` rendered from `Routes`
- `src/panel.rs`: the panel's sign-in, its queue to root, and the saved check
- `src/panel/http.rs`, `src/panel/http/`: `posthold panel`: the panel's pages on a Unix socket behind nginx
- `src/probe.rs`: `check`'s probes of ports 443, 80 and 993
- `src/acme.rs`: Let's Encrypt certificates by DNS-01 through Knot
- `src/miab.rs`: Mail-in-a-Box migration (users, aliases, Maildir, Nextcloud DAV)
- `templates/panel/`, `assets/`: the panel's pages, stylesheet and fonts
- `tests/bed/`: the end-to-end test bed; `tests/make_miab_fixture.py` builds a synthetic Mail-in-a-Box data directory
- `scripts/publish-release.sh`: signs and publishes a release's draft, then runs `deploy-site.sh`
- `scripts/deploy-site.sh`: uploads posthold.org's home page, changelog and guide
- `site/`: the posthold.org home page, served by Posthold as a website (`site/README.md`)

Builds with Rust 1.98 or newer (required by Stalwart's crates).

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
  the firewall, and before each release: `tests/bed/bed.sh test` runs the
  whole sequence. See `tests/bed/README.md`.
- **The real server** is last. Run a dev build there read-only (`check`), then
  delete it. `apply` runs only from a released binary.

## Workflow

- One branch per change.
- Commit, open a PR and merge only when asked.
- Commit messages end with a `Co-Authored-By:` line.
- No model identifiers in repository files.
- `docs/design.md` is the working copy of the design: update it in the same
  PR as the code it describes.
- `CHANGELOG.md`: each PR that changes what an operator sees adds a line
  under Unreleased, written for the person running the server. The version
  bump renames Unreleased to the version and date.
- A release is a version bump, then a `vX.Y.Z` tag that matches `Cargo.toml`.
  - A change released right away carries the bump in its own PR, as the last
    commit. A separate version-bump PR is for releasing several merged PRs.
  - `tests/bed/bed.sh test` passes once on the final code before the merge. A
    bump that changes only the version, the changelog and the bug template
    needs no second run; any other change after the run does.
  The workflow takes 12–16 minutes.
  Its release notes are that version's CHANGELOG.md section; the workflow
  refuses a tag without one. It leaves a draft: `scripts/publish-release.sh`
  signs and publishes it and updates posthold.org, on the machine with the signing key
  (`site/README.md`, Releases).

## A real server

Notes about a particular server (its name, registrar, how to reach it) go in
`AGENTS.local.md`, which git ignores. Read it if it exists.

- **DNSSEC keys:** keep `/var/lib/knot`; new keys break the published DS.
- **Generated files:** don't hand-edit them. Change `posthold.toml`, then run
  `apply`.
- **Failures:** don't work around them; record the exact error.
- **Firewall:** keep it closed. Never open 8080 or 8443.
- **Secrets:** never print the admin password, TSIG keys, the backup password,
  S3 keys or private keys.
- **Test mail:** only to addresses the user gives.
- **Destructive actions:** ask first, and before a reboot.
