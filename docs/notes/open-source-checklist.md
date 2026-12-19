# Before open-sourcing Posthold

A checklist from two code reviews (architecture; code quality and security)
and a scan of the repository, 18 December 2026. Line numbers are from `main`
at that date.

Order: **before publishing** blocks making the repository public. **Soon
after** can follow in the first weeks. **Gradually** is for contributors'
sake and has no deadline.

Pull request numbers here (#69 to #83) are from the history before the
rewrite of 18 December 2026; those pull requests are in a private archive,
not in this repository.

## Already in place

- [x] License: AGPL-3.0 in `LICENSE`; cargo-deny refuses licenses that don't combine with it.
- [x] No secrets in history: gitleaks over all commits found none; `target/` is ignored.
- [x] Font licenses: each font ships with its OFL text.
- [x] `SECURITY.md`, README, operator's guide, `CHANGELOG.md`.
- [x] CI: fmt, clippy `-D warnings`, tests, cargo-deny. `unsafe` forbidden.

## Before publishing

### Decisions

- [x] **Author email in history.** 43 commits carry the author's personal
  address; the rest use GitHub's no-reply address. Hiding it means rewriting
  history, which changes every commit hash and the tags `v0.0.1`–`v0.0.14`.
  Possible only before publishing.
- [x] **`Claude-Session:` lines** in 45 commit messages link to private
  sessions. Only worth removing in the same rewrite.
- Done on 18 December 2026 with `git filter-repo`: every author, committer
  and tagger uses the GitHub no-reply address, and no message has a
  `Claude-Session:` line. The files of `main` and of every tag are unchanged.
  GitHub keeps each pull request's original commits, which a force-push
  can't remove, so the rewritten history went to a new repository, with the
  releases copied over.

### Repository content

- [x] Move "The server: mail.posthold.org" out of `AGENTS.md` into an
  untracked local file: it is about one server, not the project.
  Done: `AGENTS.local.md`, ignored by git; `AGENTS.md` keeps the rules
  that hold for any real server.
- [x] `src/blocklist.rs:161`: replace the production server's IP in the test
  with a documentation address (`192.0.2.1`).

### Security

- [x] **Run `posthold serve` as its own user** (`src/apply.rs:839-891`).
  Done: the panel runs as `posthold-web` with no capabilities (#72), and
  nginx replaced the rest of `serve` (#76).
  Today it runs as uid 0 with capabilities dropped. Root still owns most
  files: it can read `/etc/shadow` and SSH host keys, and `AF_UNIX` lets it
  reach systemd's private socket, which trusts uid 0 fully. A memory-safety
  bug in the TLS or HTTP stack would give an attacker root.
  - `User=posthold-web` (or `DynamicUser=yes`), keep
    `AmbientCapabilities=CAP_NET_BIND_SERVICE`.
  - Certificates and `session.key` group-readable for that user.
  - Drop `AF_UNIX`; `InaccessiblePaths=/run/systemd /run/dbus`.
  - Correct `AGENTS.md` ("holds no privileges") and `docs/design.md:416`.
- [x] **Websites must not follow symlinks out of the site**
  (then `src/serve/site.rs:65`). Done: nginx serves the websites with
  `disable_symlinks on` and runs its workers as `www-data` (#76). `ServeDir` opens with `File::open`, which
  follows them, and the sandbox binds `panel/` (with `session.key`) and
  `certs/` beside `www/`. A site uploaded with `rsync -a` containing
  `favicon.ico -> /var/lib/posthold/panel/session.key` hands out the key,
  and with it a forged panel session for 12 hours. Refuse any path that
  resolves outside `site.dir`; add a test with an escaping symlink.
- [x] **Sign releases** (`src/upgrade.rs:62-75`, `README.md` and
  `site/index.html` install commands). The binary and its `.sha256` come
  from the same server, so one compromise of posthold.org reaches every
  server that runs `posthold upgrade`, as root, followed by `apply`. Sign
  with minisign or ed25519, compile the public key into the binary, verify
  before running `--version`. Install commands check the signature too.
  Done: SSH signatures (`src/sshsig.rs`), signed on the maintainer's machine.
- [x] **HTTP timeouts and a connection limit on 443 and 80**
  (then `src/serve/mod.rs:159`). Done: nginx's timeouts and per-address
  limits, explained in `nginx.conf` (#76). hyper's `auto::Builder` has no timer, so its
  default header-read timeout is silently off, and the accept loop
  (`mod.rs:110-133`) spawns without limit. A slowloris client exhausts file
  descriptors and takes down webmail, JMAP and DAV with the websites.
  `.timer(TokioTimer::new())`, an explicit `header_read_timeout`, HTTP/2
  keep-alive timeouts, a global semaphore; idle bound in `proxy.rs`.

### Correctness

- [x] Done in #70. **A failed Knot read counts as "no records"** (`src/knot.rs:343`:
  `let Ok(out) = self.knotc(&args) else { return Vec::new() }`). In
  `records::withdraw` (`src/records.rs:191-213`), a transient `knotc`
  failure makes a removed record look already gone: Posthold forgets it and
  it stays in Knot for good. `check` reports "missing" instead of "Knot
  unreachable". `Knot::read` returns `Result`; `records::load_state`
  (`records.rs:164`) errors on a corrupt file instead of returning empty.
- [x] Done in #69. **Four things `apply` enforces have no drift check**, against
  "`check` reports drift": Stalwart's listener set and binds
  (`apply.rs:793-819`), the IPv4-only MTA route (`748-755`), the webmail
  `Application` (`757-777`), `DataRetention.backupTarget` (`740-744`).

### GitHub, on the day

- [x] Pin Actions in `ci.yml` and `release.yml` to commit SHAs; checkout keeps no credentials (zizmor: no findings).
- [x] Turn on private vulnerability reporting (`SECURITY.md` links to it).
  GitHub's free plan offers it only on public repositories.
- [x] Branch protection on `main`, requiring CI (`check` and `deny`).
  Also public repositories only, on the free plan.
- [x] Dependabot alerts, and its security update pull requests.
- [x] Description, homepage and topics.
- [x] Put the repository, issues and release-notes links back on the home
  page and in `CHANGELOG.md`'s intro; redeploy the site.
- [x] Optional: `CONTRIBUTING.md` (build and test commands, `AGENTS.md`'s
  rules). It points to `AGENTS.md` rather than copying it.
- [x] Optional: issue templates. Done: `.github/ISSUE_TEMPLATE/`, a bug form asking for `posthold --version` and the output, a feature form, and the private security report as a contact link.

## Soon after

- [x] **HTTP/2 coalescing sends panel requests to the website**
  (then `src/serve/mod.rs:146-148`). Done: 421 Misdirected Request (#73);
  nginx now picks the server by Host (#76). One certificate covers
  `example.org`, `www.` and `admin.`; browsers reuse an h2 connection
  across them, but the router is chosen once from SNI. Compare Host or
  `:authority` with the connection's route; answer `421 Misdirected
  Request` on mismatch. Add a test.
- [x] **Sessions can't be revoked** (`src/panel/http.rs`: `signout`,
  `Panel::session`). Sign-out only clears the cookie; demoting the user in
  Stalwart has no effect for 12 hours. A server-side "not before" epoch
  that sign-out bumps, or re-check admin rights; `__Host-` cookie prefix.
  Done: sign-out adds one to a per-user count in `panel/sessions/`, which ends
  every older cookie, and the cookies are `__Host-`. Still open: a
  demotion takes up to 12 hours (re-checking needs a sign-in, since
  Stalwart keeps no browser session).
- [x] **No lock between mutating commands** (`main.rs`; `apply`, `queue`,
  `renew`, `backup`, `backup setup`, `restore`). Concurrent
  read-modify-writes of `posthold.toml` lose a change; a failed `apply`'s
  undo can drop the admin's edit. One `flock` on `/run/posthold.lock`;
  `queue` waits, the rest fail fast with a clear message.
  Done: every changing command waits, saying so; timers' runs must not
  fail. `queue` locks per settings change, since it waits on the backup
  and renew services, which lock themselves.
- [x] **The webmail bundle has no pinned hash** (`src/release.rs:11`,
  `apply.rs:757-777`). Stalwart fetches it from a GitHub release asset and
  serves it same-origin with JMAP. Pin and verify a SHA-256 and serve it
  locally, or turn off auto-update and name it in `SECURITY.md`.
  Done: `install::webmail_bundle` checks the pin (it matches GitHub's
  digest for the asset); Stalwart loads it from `file://`.
- [x] **`flush ruleset`** (`src/firewall.rs:36`) wipes Docker's,
  fail2ban's or the provider's tables. Flush only `table inet posthold`, or
  document it.
  Done: `destroy table inet posthold`, and no forward chain, whose drop
  would have been final for Docker's tables too.
- [x] **Root's queue reader** (`src/panel.rs:221-224`, `252-266`), once
  `serve` is not root: open with `O_NOFOLLOW | O_NONBLOCK`, require a
  regular file owned by the serve user, cap the size (about 64 KB).
  Done: `panel::read_queued` checks the opened file, owned by the queue's owner.
  The test bed then showed that a link left in the queue stopped it
  (`start-limit-hit`); root now removes every entry it takes.
- [x] **`system::write_file`** (`src/system.rs:36-50`) creates the temp file
  with umask permissions before `chmod`, with a predictable name and no
  fsync. `OpenOptions::mode(mode).create_new(true)` with `O_NOFOLLOW`,
  `std::os::unix::fs::chown`, `sync_all`, then rename.
  Done: the mode was already set at creation (`create_new`, which also
  refuses a link); now `fchown` on the open file, `sync_all`, rename, then
  the directory is synced.
- [x] **Authorization by error text** (`src/stalwart.rs:83-90`):
  `is_admin` matches `"JMAP error"` / `"status code 403"`. A typed
  `StalwartError` so a reworded message can't change who signs in.
  Done: a typed `CallError` (Denied, Method, Other) from one `try_call`;
  `is_admin` and `wait_ready` match on it. It already failed closed: only a
  successful read counted as admin.
- [x] Nits (all done):
  - [x] Strip control characters from Stalwart's `error` parameter before
    it reaches the page and the journal (`src/panel/http.rs:403`).
    Done: control characters dropped, at most 100 characters.
  - [x] `acme.rs:261` removes the whole TXT RRset at `_acme-challenge`;
    remove only Posthold's value (one writer per RRset).
    Done: `Knot::add_txt` and `remove_txt` touch only Posthold's value.
  - [x] `Fqdn::child` (`config.rs:44`) skips the length check;
    `apply.rs:426` then `expect`s on `hostmaster.{zone}` and panics for a
    243–253 character zone.
    Done: `Config::validate` refuses a hosted name without room for
    `ua-auto-config.`, the longest label Posthold adds.
  - [x] `S3Endpoint` accepts a non-numeric port.
  - [x] Document that Stalwart trusts PROXY headers from loopback
    (`docs/design.md`, "Client IPs survive").
  - [x] `main.rs` module doc omits `queue`; there is no `--help`.
  - [x] Misplaced doc comment: `apply.rs:565-571` describes
    `stalwart_certificate` but sits on `panel_client`.

## Gradually, for contributors

- [x] **Split `apply.rs`** (1,944 lines; `run_checks` 260 lines,
  `stalwart()` 153). One file per owned resource with `apply` and `check`
  side by side, so a missing check shows in review. `apply` and `check`
  become loops over that list.
  Done: `src/apply/` holds `host`, `zone`, `mail`, `dns_records`, `sites`
  and `backups`, each with its apply and its check and their tests;
  `apply.rs` runs them from one list, `PARTS`.
- [x] **One renderer for systemd units** built from `paths::*`: today unit
  texts hard-code `/usr/local/bin/posthold` and the queue path
  (`apply.rs:60-116`, `839-913`). Unit names as constants with
  `unit_active` / `unit_enabled` helpers (17 repeated literals).
  Done: `src/units.rs` renders every unit from `paths::*`, byte for byte
  as before, and holds their names with `is_active` / `is_enabled`.
- [ ] **Break module cycles**: `apply ↔ install`, `apply ↔ backup`,
  `apply ↔ records`, `config → records → apply → config`, `panel → apply`,
  `apply → panel`. Move `own_records`, `caa_records` and `Rrset` out of
  `apply`; prompts and downloads out of `install` (restore and upgrade use
  them); one `now()` and one random helper.
- [ ] **Make the privilege boundary visible**: split `src/panel.rs` into a
  request protocol (`posthold panel` uses it, no `apply` import) and a
  root-only worker; rename so `src/panel.rs` and `src/panel/http.rs`
  aren't confused; a test that nothing under `panel/http` imports `apply`,
  `install` or `system::write_file`.
- [ ] **Typed errors** at each adapter (Stalwart, Knot, commands), `String`
  only in `main`. `s3::S3Error` is the model. Remove the 23 `let _ =` in
  non-test code or justify each.
- [ ] **Typed Stalwart writes and DNS types**: an object-name trait so
  `s.get::<Domain>()` needs no string; property names as constants next to
  the type; an `RType` enum instead of `&str`; one zone-line parser shared
  by `Knot::read` and `intended_rrsets` (`apply.rs:1788`).
- [ ] **Tests for what decides changes**: split plan from execute (pure
  `plan_*` functions), pass a context with fakes for Stalwart, Knot and the
  host, so "a second `apply` changes nothing" is unit-tested.
- [ ] **Untested today**: sign-in (`signin_done`, `is_admin`), `run_queue`
  with bad or stale files, SNI dispatch end to end, security headers on
  every route, `write_file` modes, `upgrade` refusing a bad hash or version,
  `firewall.rs`, `probe.rs`.
- [x] **A scripted test-bed run**: `bed.sh test` runs install, apply
  (output exactly `apply: done` the second time), check (exit 0), backup and
  restore; nightly or on a label.
  Done: `bed.sh test`, run before each release. Not in CI: there it
  failed now and then for the bed's own reasons, and a check that fails at
  random gets ignored. It found a real bug on its first runs (#17).
- [ ] **One async runtime helper** for `acme`, `probe` and `rustic_s3`
  (five runtimes today; calling one from inside `serve` would panic), and
  `spawn_blocking` for file reads in panel handlers.
- [ ] **Fewer HTTP stacks**: ureq 2 (which turns on rustls's `ring`),
  reqwest via OpenDAL, hyper-rustls via instant-acme, and a hand-written
  client in `probe.rs`. Move to ureq 3 or one client; ask Stalwart for a
  leaner `registry` feature set (it pulls a second `aws-lc-sys`). Note why
  `s3.rs` exists beside OpenDAL.
- [ ] **Panel boilerplate**: session and CSRF as axum extractors instead of
  per handler; `Csrf` is declared twice.
- [ ] `findings::Finding.component` as an enum, not a string the panel maps
  back.
