# Changelog

What changes on a server with each release, for the person running it.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
Each pull request adds its lines under Unreleased; the version-bump pull
request renames that section to the new version.

## [Unreleased]

## [0.0.25] - 2026-12-29

### Added

- `posthold unblock <address>` lets an address that Stalwart blocked connect again.
- The guide's Mail-in-a-Box part covers the whole move: the old server's name, contacts and calendars on each device, and what to do when an address is blocked.

### Changed

- A name that one of your A, AAAA or CNAME records points at this server is now answered by nginx: webmail moves to the hostname, and devices that still sync with Mail-in-a-Box there are turned away. Before, one such request made Stalwart block their address.
- Port 443 refuses names Posthold doesn't know, such as those of a wildcard record or another DNS host. They used to reach Stalwart. Give a name you use its own `[[record]]`.

### Fixed

- `migrate` keeps the old Mail-in-a-Box server's name working: it adds records that point it at this server. Other mail servers can use the old name for a day or more after the move, and their mail was returned. The enforced MTA-STS policy names the old server too while those records exist, so Gmail and Outlook deliver there as well.
- `restore` onto another address also changes your own `[[record]]` tables that pointed at the old one.

## [0.0.24] - 2026-12-29

### Added

- `install` and `restore` turn off SSH password sign-in when root already has an SSH key. Without a key they leave it on and say so.
- `check` warns when SSH accepts passwords, with the command that turns them off. An upgrade changes nothing by itself; if your server accepts passwords, the next nightly mail mentions it once.
- `check` warns when a security update, such as a new kernel, needs a reboot to take effect.
- DANE: Posthold publishes TLSA records for the mail server, so servers that check them deliver only over encryption to this very server. They count once the domain's DS record is at the registrar. Certificates now keep their key when they renew, so the records stay valid.

### Changed

- MTA-STS is enforced instead of in testing mode: servers that follow it no longer deliver mail here without verified encryption. `check` has a line for it.

### Fixed

- With more than one domain, a mail server that did not say which name it wanted could be shown another domain's certificate. It now always gets the one for the server's name.

## [0.0.23] - 2026-12-29

### Fixed

- Every domain now gets a certificate for mail setup, not only the one the server's name is in. Without it, mail apps could not set themselves up from an address in the other domains, and other servers could not read those domains' MTA-STS policy. The first `apply` orders the missing ones; a new domain waits until its nameservers point here, and the hourly renewal orders it then. `check` has a line for each.

## [0.0.22] - 2026-12-29

### Changed

- Stalwart 1.4.0, with the security fixes of 1.3.2 and 1.4.0. Among them: the TLS handshake signature is checked on DANE deliveries, OAuth clients that register themselves can no longer get full access through the device sign-in, and one message can no longer use up the server's memory through a Sieve script. `apply` restarts Stalwart once. Stalwart's new public calendar links need permissions that its upgrade doesn't add to existing servers; see its [release notes](https://github.com/stalwartlabs/stalwart/releases/tag/v1.4.0).
- The webmail is Bulwark 1.26.3, which Stalwart 1.4.0 needs. It fixes actions in a shared mailbox that could reach a message in the wrong one.

### Fixed

- `install` and `restore` work again on a new server. Stalwart's project removed the 1.3.1 download that 0.0.21 asks for.

## [0.0.21] - 2026-12-29

### Fixed

- Webmail and Stalwart's `/admin` no longer stop working after about 10 days. Stalwart unpacked them into `/tmp`, where Debian deletes files nobody has used for 10 days; they are now in `/var/lib/stalwart/tmp`. The first `apply` restarts Stalwart once. On an older version, `systemctl restart stalwart` brings them back for another 10 days.
- `check` asks for a webmail page and reports one that doesn't load; `apply` has Stalwart load the webmail again.

## [0.0.20] - 2026-12-21

### Added

- `posthold validate` checks `posthold.toml` without changing anything.

### Changed

- Install is shorter and ends with what to do next: the panel's address and sign-in, the backup password to store, the registrar's records and the DS record. apt's output shows only if it fails, and the closing check prints a count and only what needs you.
- Install lists the reverse DNS each address needs from your hosting provider beside the registrar's records, and says whether it is already set.
- The backup password is printed once, at the end of install, instead of in the middle of its output.
- HTTP backup endpoints must use private, loopback or shared IPv4 addresses. Tailscale addresses still work. Switch other HTTP endpoints, including link-local addresses, to HTTPS before upgrading.
- After a panel change is saved, a failed apply leaves the requested settings in place. Correct the error and run `posthold apply` again.
- Configuration now rejects duplicate domains, unknown record fields and conflicting TTLs in one DNS record set.
- `check` compares live firewall rules, Stalwart domain settings and mail DNS values. `apply` repairs drift and retries interrupted service changes.

### Fixed

- A temporary error reading Stalwart's backup status no longer cancels the nightly snapshot.
- A saved domain still waiting for its first `apply` no longer blocks backups of existing zones. Restore creates the pending zone from the saved settings.
- A TTL-only edit now updates custom DNS records. TXT values beside SPF keep the shared TTL.
- New backups preserve custom DNS ownership and migration history so removing records and repeating migrations work after restore.
- Installation makes the binary executable by the panel even when downloaded with a restrictive umask.
- `posthold upgrade` refuses a release that does not accept your `posthold.toml`, and nothing changes. Correct the file, then upgrade again. This takes effect from the next upgrade; upgrading from 0.0.19 or older, `apply` reports the file's error instead.
- A domain added in the panel that Stalwart does not have yet no longer blocks adding DNS records for every domain.
- `apply` removes an old POP SRV record that points at a previous hostname.
- `apply` waits for Stalwart to republish missing mail records, and reports them only when something changed, so a second `apply` stays quiet.

## [0.0.19] - 2026-12-19

### Changed
- `posthold migrate` keeps each Nextcloud calendar and address book separate, with its name. They used to be merged into the default one, and an event whose file name was already taken there was refused with `HTTP 403`.
- `migrate` lists the users whose mail filters it leaves behind. It used to drop them without a word.

### Fixed
- `migrate` no longer sends invitations for the events it imports. Stalwart mailed the guests of every upcoming event a user had organized.
- A second `posthold migrate` leaves alone what the first one imported. It used to undo changes to contacts and events, bring back deleted ones and messages that were moved or deleted, and set the old catch-all again. It now keeps a record in `/var/lib/posthold/migrated.json`. If your first run was with 0.0.18 or older, there is no record of it yet: things deleted or moved since can still come back once, and events from calendars other than the default one are added again in their own calendar.
- `migrate` leaves out the events in Nextcloud's trash, which came back as if never deleted, and its copies of calendars subscribed to elsewhere.
- A second `posthold migrate` no longer stops with `mailbox ...: already exists` when a user has folders inside folders. It finds the ones the first run created, and brings over only new mail.

## [0.0.18] - 2026-12-19

### Changed
- `check` prints its lines grouped by what they are about: the server, Knot, Stalwart, DNS records, the websites, then the backups.

### Fixed
- A website certificate order no longer puts its `_acme-challenge` value beside Stalwart's at a different TTL. In 0.0.17, if both were there at once, Knot could not load the zone after a restart or a restore, and served only the records Posthold writes itself. Posthold now uses Stalwart's TTL (300 seconds), and the TTL of any value already there.

## [0.0.17] - 2026-12-18

### Added
- `posthold --help` lists the commands.

### Changed
- The webmail is downloaded by Posthold and checked against a pinned SHA-256, then served from `/usr/local/share/posthold/`; Stalwart no longer fetches it from GitHub. `check` reports a copy that changed, and `apply` replaces it.
- Signing out of the panel ends the sign-in in every browser, not just the one you clicked in. Everyone signs in again once after the upgrade: the cookie has a new name.
- Commands that change the server run one at a time. A second one prints `posthold: waiting for another posthold command to finish` and waits, so two changes to `posthold.toml` made by posthold, from the command line or the panel, no longer overwrite each other. Editing the file by hand is not covered: see "One change at a time" in the guide.
- `apply` replaces only Posthold's own firewall table, `inet posthold`. Before, it removed every table, including Docker's, fail2ban's or the provider's. Posthold's table no longer has a forward chain, so containers' forwarding works. If IP forwarding is on (you turned it on, or Docker did), check your forward rules before upgrading: nothing from Posthold drops forwarded traffic now, so Docker's published ports, for one, become reachable as Docker intends.
- `posthold upgrade` downloads releases from GitHub instead of posthold.org. It still installs only a release signed with Posthold's key.

### Fixed
- Website certificate orders add and remove only their own `_acme-challenge` value; another one at the same name, such as Stalwart's, stays. A value left by an interrupted order is removed by the next hourly renewal.
- `posthold.toml` refuses a hostname or domain so long that names Posthold adds under it would pass 253 characters; `apply` would have stopped with a panic.
- `posthold.toml` refuses an S3 endpoint whose port is not a number.
- A link, pipe or directory in the panel's queue is removed instead of stopping the queue: before, it kept starting `posthold queue` until systemd gave up, and the panel's requests stopped running.
- A power loss while Posthold writes a file can no longer leave it empty: each file reaches the disk before it replaces the old one.

### Security
- The panel's requests are read more carefully by root: never through a link, never a pipe, only a file the panel owns, and at most 64 KB. Before, a compromised panel could make root's queue run hang on a pipe, or follow a link to another file.

## [0.0.16] - 2026-12-18

### Security
- `posthold upgrade` installs only a release signed with Posthold's release key, which is built into Posthold. It used to check a SHA-256 that came from the same place as the binary. The install commands check the signature too, with `ssh-keygen`.

### Fixed
- When adding a domain fails, the panel points to `journalctl -u posthold-panel`, not the `posthold-serve` unit 0.0.15 removed.

## [0.0.15] - 2026-12-18

### Added
- IPv6, optional: set `ipv6` in `posthold.toml` (install and restore ask for it) to publish AAAA records beside the A records and let Stalwart send over IPv6 from that address, after IPv4. `check` reports that the address is on the server and that its reverse DNS is the hostname; ask your hosting provider to set that first. Install prints the IPv6 glue records.
- `posthold check` reports changes made in Stalwart's web UI to its listeners, to the webmail, and to Stalwart's own scheduled backup.
- `check` (and the panel's Status page) reports what only your hosting provider or registrar can fix: the server's reverse DNS, whether it reaches other mail servers on port 25, each domain's nameservers, glue and DS record as the parent zone holds them, and disks more than 85% full.
- Add a domain from the panel's Websites page. It is saved to `posthold.toml` and applied at once, and its card shows the nameservers to set at its registrar.

### Fixed
- Browsers no longer get "too many redirects" on a website or the panel. A browser reuses one connection for every name the certificate covers (such as `example.org`, `www.example.org` and `admin.example.org`), and the web server answered a request for one name as if it were for another. nginx now answers each request by the name it asks for.
- DNS records you removed no longer come back after Knot restarts. Debian's Knot 3.4 could lose a removal once more than 20 changes had piled up. `posthold check` warns when Knot still holds removals from older releases that a restart could undo; don't restart Knot while it does.
- When Knot can't be read, `apply` stops with the error instead of forgetting custom records it should remove, and `check` says the records could not be checked instead of listing them as missing.
- A damaged custom-records.json stops `apply` with an error instead of being taken as empty.
- `posthold apply` sets a Stalwart listener's protocol back when it was changed, instead of restarting Stalwart on every run without fixing it.
- Private keys and other files Posthold writes are created with their final permissions, so a key is no longer readable by other users for a moment while it is written.

### Changed
- nginx (Debian's package) now serves ports 443 and 80, in place of `posthold serve`: it passes mail names through to Stalwart still encrypted, serves the websites and redirects, and sends the panel's name to the panel. The first `posthold apply` after upgrading installs nginx, writes `/etc/nginx/nginx.conf`, stops `posthold serve` and removes its unit; websites and webmail are down for about a second. Don't edit `nginx.conf`: `apply` overwrites it and `check` reports changes. nginx gets Debian's security updates.
- Logs for the websites, redirects and the panel are in `/var/log/nginx/access.log`, and one line per connection on port 443 (Stalwart's included) in `/var/log/nginx/stream.log`, rotated daily and kept for 14 days.
- The panel is now its own service, `posthold-panel`, running as the unprivileged user `posthold-web` with no capabilities, behind nginx on a local socket. It can no longer read the websites' certificate keys, which are root's alone.
- Website files must be readable by everyone (mode 0644, folders 0755): nginx's workers run as `www-data`. Symlinks in a site are no longer followed; they answer 403. The panel's upload command copies what a link points to.
- Automatic security updates keep Posthold's `knot.conf` and `nginx.conf` when a package update ships a new default, instead of skipping that update.
- Saving `posthold.toml` keeps comments beside a changed value, such as the `domains` line.

## [0.0.14] - 2026-12-18

### Added
- The panel's Websites page: each domain's site, its certificate and why one is missing, the upload command, and "Retry certificate now".
- The panel's Backups page: each copy and its latest run, problems from the latest check, recent runs, "Back up now", and a switch for the copy on this server.

### Changed
- The install commands download from posthold.org/releases, as `posthold upgrade` does.
- `posthold backup` records each run's result for the panel, in `/var/lib/posthold/panel/backups.json`.
- The panel won't turn off the copy on this server while there is no off-site copy: that would stop backups.

### Fixed
- Websites send text files (`.txt`, `.css`, `.js`) as UTF-8, so text beyond ASCII is no longer garbled.

## [0.0.13] - 2026-12-17

### Added
- `posthold upgrade`: backs up, installs the newest release and runs `apply`.
- A home page for posthold.org.
- The panel's DNS records page: add and delete your own records for each domain, and see the ones Posthold and Stalwart keep. A change is saved to `posthold.toml` and applied at once; if `apply` fails, both go back as they were.
- Tabs in the panel, between Status and DNS records.

### Changed
- `apply` installs the Stalwart version the release pins, and restarts Stalwart when it replaces it. Before, only `install` did.
- A repeat `posthold migrate` skips what an earlier run imported: users, lists, and messages already in the same mailbox.
- `migrate` leaves out Nextcloud's system address book, which held no one's contacts.
- `backup setup` restarts `posthold serve` itself after saving `posthold.toml`.
- Saving `posthold.toml` (`backup setup`, `restore`, the panel) keeps your comments and changes only what differs. Before, it rewrote the whole file.
- The Status page says what the panel is running, such as "Backing up...", not only a check.
- `check` saves the records Posthold and Stalwart keep, for the DNS records page.
- The README is for newcomers; the operator's detail moved to `docs/guide.md`.

### Security
- Stalwart 1.3.1: trace logs no longer hold credentials, Sieve `:regex` can no longer take time quadratic in the message size, mail with no From header and no DMARC author domain is rejected, and MTA-STS certificate checking is fixed.

## [0.0.12] - 2026-12-17

### Fixed
- `backup setup` works with Backblaze B2: the bucket's lifecycle rule no longer asks for delete-marker cleanup, which B2 refused.

## [0.0.11] - 2026-12-17

### Changed
- The panel's Status page is redesigned.
- The panel remembers Stalwart's consent and logs refused sign-ins.
- Errors about the backup bucket are in plain words.

### Fixed
- A domain inside another listed domain (`box.example.org` next to `example.org`) is served from its parent's zone. Before, it got a zone of its own that no resolver asked.
- `apply` restarts `posthold serve` when `serve` is reading an old `posthold.toml`, so a new domain's website answers without a manual restart. `check` reports it.

### Security
- rusqlite 0.41, for RUSTSEC-2026-0459 in the bundled SQLite that `migrate` uses.

## [0.0.10] - 2026-12-17

### Added
- The panel at `admin.<primary domain>`: sign-in through Stalwart, and a status page.
- Custom DNS records under `[[record]]` in `posthold.toml`.
- `check` asks DNS blocklists, at their own nameservers, whether the server is listed.

### Fixed
- `apply` registers Stalwart's ACME provider when install's bootstrap could not.

## [0.0.9] - 2026-12-17

### Added
- `posthold report`: mails `check`'s problems to `admin_email` each night, when they changed.

## [0.0.8] - 2026-12-17

### Changed
- `check` tests Stalwart's certificate as mail clients see it.

### Fixed
- `check`'s CAA line is accurate.

## [0.0.7] - 2026-12-17

### Changed
- Posthold owns the CAA record, pinning Stalwart's ACME account and its own.

## [0.0.6] - 2026-12-17

### Changed
- Off-site backups use an S3 backend built into the binary.

## [0.0.5] - 2026-12-17

### Added
- `posthold serve`: websites for each domain, in front of Stalwart on ports 443 and 80.
- `posthold backup` and `posthold restore`, with a local copy by default and an optional S3 bucket with object lock.

### Changed
- `postmaster@` is forwarded to the admin; POP3 is no longer advertised.
- `install` puts `posthold` on the PATH.

## [0.0.4] - 2026-12-16

### Changed
- `install` asks for the registrar's delegation before it runs, and says when to add the DS record.
- `check` tests every published record.

### Fixed
- The host's name is in `/etc/hosts`.

## [0.0.3] - 2026-12-16

### Added
- `posthold --version`.

### Fixed
- Fixes from the mail.posthold.org field test.
- `install` says what it waits for; HTTP calls have time limits.

## [0.0.2] - 2026-12-16

### Fixed
- Fixes from the first install on a real server.

## [0.0.1] - 2026-12-16

### Added
- `posthold install`, `apply`, `check` and `migrate`, with Stalwart for mail and Knot for DNS.

[Unreleased]: https://github.com/zkanda/posthold/compare/v0.0.25...HEAD
[0.0.25]: https://github.com/zkanda/posthold/compare/v0.0.24...v0.0.25
[0.0.24]: https://github.com/zkanda/posthold/compare/v0.0.23...v0.0.24
[0.0.23]: https://github.com/zkanda/posthold/compare/v0.0.22...v0.0.23
[0.0.22]: https://github.com/zkanda/posthold/compare/v0.0.21...v0.0.22
[0.0.21]: https://github.com/zkanda/posthold/compare/v0.0.20...v0.0.21
[0.0.20]: https://github.com/zkanda/posthold/compare/v0.0.19...v0.0.20
[0.0.19]: https://github.com/zkanda/posthold/compare/v0.0.18...v0.0.19
[0.0.18]: https://github.com/zkanda/posthold/compare/v0.0.17...v0.0.18
[0.0.17]: https://github.com/zkanda/posthold/compare/v0.0.16...v0.0.17
[0.0.16]: https://github.com/zkanda/posthold/compare/v0.0.15...v0.0.16
[0.0.15]: https://github.com/zkanda/posthold/compare/v0.0.14...v0.0.15
[0.0.14]: https://github.com/zkanda/posthold/compare/v0.0.13...v0.0.14
[0.0.13]: https://github.com/zkanda/posthold/compare/v0.0.12...v0.0.13
[0.0.12]: https://github.com/zkanda/posthold/compare/v0.0.11...v0.0.12
[0.0.11]: https://github.com/zkanda/posthold/compare/v0.0.10...v0.0.11
[0.0.10]: https://github.com/zkanda/posthold/compare/v0.0.9...v0.0.10
[0.0.9]: https://github.com/zkanda/posthold/compare/v0.0.8...v0.0.9
[0.0.8]: https://github.com/zkanda/posthold/compare/v0.0.7...v0.0.8
[0.0.7]: https://github.com/zkanda/posthold/compare/v0.0.6...v0.0.7
[0.0.6]: https://github.com/zkanda/posthold/compare/v0.0.5...v0.0.6
[0.0.5]: https://github.com/zkanda/posthold/compare/v0.0.4...v0.0.5
[0.0.4]: https://github.com/zkanda/posthold/compare/v0.0.3...v0.0.4
[0.0.3]: https://github.com/zkanda/posthold/compare/v0.0.2...v0.0.3
[0.0.2]: https://github.com/zkanda/posthold/compare/v0.0.1...v0.0.2
[0.0.1]: https://github.com/zkanda/posthold/releases/tag/v0.0.1
