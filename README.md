# posthold

Your own mail server, in one command. Posthold turns a fresh Debian 13 server
into a mail host: Stalwart for mail, calendars and contacts, Knot DNS as its
own DNSSEC-signed nameserver, Bulwark webmail, a static website per domain,
nightly backups on the server and in an S3 bucket with object lock, and a
panel that checks all of it. It is a spiritual successor to
[Mail-in-a-Box](https://mailinabox.email), and can import one.

Website: [posthold.org](https://posthold.org). Design: [docs/design.md](docs/design.md).

![The panel's status page: problems first, in plain words, with the command that fixes each](docs/screenshots/status-problems.png)

**Early software.** It runs mail.posthold.org, and every change runs end to end
in a Debian 13 test bed before release. Expect changes between releases, and
read the release notes before upgrading.

```
posthold install              set up this server; asks four questions
posthold apply                make the system match /etc/posthold/posthold.toml
posthold check                report drift, DNS and firewall status
posthold migrate <user-data>  import a Mail-in-a-Box /home/user-data
posthold backup setup         add an off-site copy in an S3 bucket with object lock
posthold backup               back up now (the nightly timer runs this)
posthold restore              rebuild a fresh server from its newest backup
posthold serve                the web server on ports 443 and 80 (run by systemd)
posthold renew                order due certificates (the hourly timer runs this)
posthold --version            print the version and the pinned Stalwart version
```

## Download

Each tag `vX.Y.Z` publishes a release with the binary and its SHA-256
(`.github/workflows/release.yml`). On the server, as root:

```
cd /tmp
curl -fsSL --remote-name-all \
  https://github.com/zkanda/posthold/releases/latest/download/posthold-x86_64-linux \
  https://github.com/zkanda/posthold/releases/latest/download/posthold-x86_64-linux.sha256
sha256sum -c posthold-x86_64-linux.sha256
chmod +x posthold-x86_64-linux
./posthold-x86_64-linux install    # copies itself to /usr/local/bin/posthold
```

## What `install` does

1. Checks: root, Debian 13, x86_64, systemd, not installed yet, and outbound
   port 25 (it greets Gmail's or Outlook's mail server). Refuses otherwise.
2. Asks: hostname, primary domain, admin email, public IPv4 (a private,
   shared or reserved address is refused). Reports a missing or wrong PTR record.
   Prints the glue records and nameservers to set at the registrar right away,
   and waits for Enter: delegating later leaves the registrar's placeholder
   records in resolver caches, which delays DKIM and Let's Encrypt.
3. Copies itself to `/usr/local/bin/posthold`, then installs Debian packages:
   knot, nftables, unattended-upgrades.
4. Generates the TSIG key Stalwart signs its DNS updates with.
5. Downloads Stalwart 1.3.0 and verifies its pinned SHA-256.
6. Writes the nftables ruleset (25, 53, 80, 443, 465, 993 and sshd's ports),
   daily security upgrades, and `stalwart.service`; sets the system hostname and its `127.0.1.1` line in `/etc/hosts`, and tells cloud-init to keep both.
7. Renders `knot.conf`, restarting Knot when its listen settings change, and
   creates each zone with SOA, NS and A records through Knot's control socket.
8. Starts Stalwart in bootstrap mode on loopback and completes setup with one
   `x:Bootstrap/set` call built from Stalwart's own types.
9. Publishes Stalwart's default record types (CAA included; TLSA and the
   DKIM2 policy are not), makes `postmaster@` each domain a list forwarding to
   the admin email, sends mail over IPv4 only, installs Bulwark at
   `/webmail`, removes the POP3 and ManageSieve listeners and stops advertising
   them (SRV records, autoconfig), binds HTTP to loopback and HTTPS to
   `127.0.0.1:8443` behind `posthold serve`, restarts Stalwart, and deletes SRV
   records from Knot that Stalwart no longer generates.
10. Writes `/etc/posthold/posthold.toml`, creates each website's directory,
    orders the websites' certificates, and starts `posthold serve` and the
    hourly renewal timer (see Websites).
11. Repeats the delegation steps, prints the DS record with when to add it
    (24 to 48 hours after the nameserver change), waits up to a minute for a
    DKIM key to become active, and runs `check`.

Every step is idempotent: a failed install can be run again.

## Panel

The panel is at `https://admin.<primary domain>`, the first domain in
`posthold.toml`. A `[[record]]` at that name keeps the name for the record,
and there is no panel. Sign in with Stalwart's administrator account, or any
account with the administrator role. Stalwart's own login page asks for the
password; the panel never sees it.

- **Status:** the latest check, from the nightly report or from "Run check
  now". Problems come first, in plain words, each with the command or page
  that fixes it; then what is still waiting, the DS record for your
  registrar, and every passing check by area. It follows the system's light
  or dark setting.
- **Webmail, Users, Account:** links to Stalwart's webmail, its
  administration (users, aliases, quotas) and your own account.

![The status page in dark mode, with every check passing](docs/screenshots/status-clear-dark.png)

A sign-in lasts 12 hours. The panel runs as an unprivileged part of
`posthold serve`: it asks root to run a check through a queue, and changes
nothing itself.

## Websites

`posthold serve` owns ports 443 and 80. It reads the server name a client
asks for before decrypting anything:

```
port 443 ──name──┬─ the hostname, autoconfig.*, autodiscover.*,  ─▶ Stalwart, 127.0.0.1:8443
                 │  mta-sts.*, ua-auto-config.*, unknown or none     still encrypted, PROXY v2 header
                 ├─ <domain>                                     ─▶ /var/lib/posthold/www/<domain>
                 ├─ www.<domain>                                 ─▶ 308 to https://<domain>
                 └─ admin.<primary domain>                       ─▶ the panel
port 80  ────────── any name above                               ─▶ 308 to https
```

Mail, webmail and Stalwart's admin are untouched: their connections pass
through and Stalwart terminates TLS with its own certificate. The PROXY header
gives Stalwart the client's real address.

Each domain gets a website. To publish one, upload its files to
`/var/lib/posthold/www/<domain>/` over SFTP; `index.html` is the home page.
Until there is one, `/` shows a placeholder page. Files are served as they
are: no scripts run, only GET and HEAD are answered, and dotfiles (`.git`,
`.env`) are never served. A domain that is also the mail hostname gets no
website.

Certificates come from Let's Encrypt, one per domain covering `<domain>` and
`www.<domain>`, proved with a DNS record that Posthold writes into Knot (no
port 80 challenge). They are ordered once the domain's nameservers point to
this server. Until then, and if ordering fails, the site uses a self-signed
certificate: browsers warn, then show it. `posthold-renew.timer` runs
`posthold renew` hourly; it renews with a third of the lifetime left and
reloads `posthold serve`. `check` fails when a certificate has a sixth of its
lifetime left, when one is missing although the domain is delegated, and when
a site does not answer with its stored certificate.

`posthold serve` runs as root with only the capability to bind ports below
1024, and sees read-only copies of `posthold.toml`, the websites and the
certificates; Stalwart's and Knot's data are hidden from it. `systemctl reload
posthold-serve` rereads the certificates. After a change to `posthold.toml`,
run `posthold apply`: it restarts `posthold serve` so it reads the new file.

## Custom DNS records

Records of your own, such as a CNAME for a blog hosted elsewhere or a TXT
record a service asks for to verify the domain, go in `posthold.toml` as
`[[record]]` tables. `apply` publishes them; `check` fails while one is not
served.

```
[[record]]
name = "blog.example.org"
type = "CNAME"
value = "example.github.io"

[[record]]
name = "example.org"
type = "TXT"
value = "google-site-verification=..."

[[record]]
name = "_sip._tcp.example.org"
type = "SRV"
priority = 10
weight = 5
port = 5060
value = "sip.example.org"
ttl = 300             # seconds; 3600 when left out
```

Types: `A`, `AAAA`, `CNAME`, `TXT`, `MX` (with `priority`) and `SRV` (with
`priority`, `weight` and `port`). The name must be inside a hosted domain.
`apply` refuses a record that would collide with one Posthold or Stalwart
publishes: the A records of each domain, its `www`, the panel's `admin`, the
hostname, `ns1` and `ns2`; the mail records (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, SRV,
autoconfig); and a CNAME beside other records. A TXT record next to
Stalwart's SPF at a domain is fine, unless it is a second SPF record.
Removing a table and running `apply` removes the record.

## Backups

Every night, one encrypted [restic](https://restic.net) snapshot, written by
rustic's library, into two repositories: one on this server (on by default),
and one in an S3 bucket once `posthold backup setup` has run. A snapshot holds mail,
calendars, contacts, accounts and settings (Stalwart's own backup), the
signed zones and DNSSEC keys (Knot's zone backup), `/etc/posthold`, and the
websites. Certificates are not kept: a restored server orders new ones.

```
posthold-backup.timer, 03:30 (+0-30 min)
  -> Stalwart backup ----\                                 /-> /var/backups/posthold (always)
  -> Knot zone backup ----+-> /var/lib/posthold/staging --+
  -> /etc/posthold ------+      deleted afterwards          \-> S3 bucket with object lock
  -> websites -----------/
```

Each repository keeps 7 daily, 4 weekly and 12 monthly snapshots. `check`
fails when either one's newest snapshot is older than 26 hours, and warns
while there is no off-site copy.

Install creates the repository password, prints it once, and takes the first
backup. **Store the password outside this server**: without it the backups
cannot be read. It stays in `/etc/posthold/backup.toml` (root only).

The local copy is on the same disk as the mail: it helps when data is lost or
damaged, not when the server is. It costs about one more copy of the mail in
disk space; to stop it, set `local = false` under `[backup]` in
`posthold.toml` and run `apply`. The copy already made stays until you delete
it. With neither copy, backups are off and `check` warns.

```
[backup]
local = true          # the default

[backup.s3]           # written by `posthold backup setup`
endpoint = "https://fsn1.your-objectstorage.com"
region = "fsn1"
bucket = "example-posthold-backups"
```

Off-site:

`posthold backup setup` asks for the endpoint, region, bucket and access key.
The bucket must have **object lock**, which most providers only offer when
the bucket is created. Setup refuses a bucket without it, makes new objects
locked for 30 days (governance mode, unless the bucket already locks for 30
days or more), and sets a lifecycle rule that deletes data a day after it is
unused and unlocked. Each backup extends the lock of every object still in
use, so the oldest mail never goes unlocked. Pruning only adds delete
markers; the locked versions stay.

`posthold restore`, on a fresh Debian 13 server, asks where the backup is:
the bucket, or a directory holding a copy of `/var/backups/posthold`. It
installs everything from the newest snapshot, asks for the new server's
IPv4, and takes a first backup. DKIM and DNSSEC keys come back, so the DS
record does not change; if the address changed, it prints the glue records
to update at the registrar.

After an attacker deletes or overwrites backups in the bucket, the locked
versions are still there. Copy the repository as it was before the attack,
then restore from the copy, for example with rclone:

```
rclone copy --s3-version-at "2026-12-20 03:00" remote:BUCKET/posthold /srv/backup
posthold restore    # answer /srv/backup
```

## Files

| Path | Owner |
| --- | --- |
| `/etc/posthold/posthold.toml` | the admin |
| `/etc/posthold/stalwart.tsig`, `stalwart-admin.toml`, `backup.toml`, `acme-account.json` | posthold (root only) |
| `/var/lib/posthold/www/<domain>/` | the admin: each website's files |
| `/var/lib/posthold/certs/` | the websites' certificates (root only) |
| `/var/lib/posthold/panel/` | the panel's cookie key, its latest check and its request queue (root only) |
| `/etc/systemd/system/posthold-backup.{service,timer}`, `posthold-serve.service`, `posthold-renew.{service,timer}`, `posthold-report.{service,timer}`, `posthold-queue.{path,service}` | generated by posthold |
| `/var/backups/posthold` | the local backup repository (root only) |
| `/var/cache/posthold/rustic` | the backup repositories' index cache |
| `/etc/knot/knot.conf`, `/etc/nftables.conf`, `/etc/systemd/system/stalwart.service` | generated by posthold |
| `/usr/local/bin/stalwart`, `/etc/stalwart/`, `/var/lib/stalwart/` | Stalwart |

## Source

- `src/install.rs`: the install steps and Stalwart bootstrap
- `src/apply.rs`: `apply` and `check`
- `src/config.rs`: `Config`, the typed `posthold.toml`
- `src/stalwart.rs`: JMAP registry client over Stalwart's own `registry` crate (tag v1.3.0)
- `src/knot.rs`: typed `knot.conf` and control-socket record transactions
- `src/firewall.rs`: the nftables ruleset
- `src/release.rs`, `src/paths.rs`: pinned versions and the fixed file layout
- `src/backup.rs`: `backup`, `backup setup` and `restore`
- `src/s3.rs`: the bucket's object lock, lifecycle and retention calls
- `src/rustic_s3.rs`: the off-site repository's storage: S3 through OpenDAL, with only S3 compiled in
- `src/web.rs`: `Routes`, the typed table of which name goes where on port 443
- `src/serve/`: `posthold serve`: name routing, the passthrough to Stalwart, websites, redirects, and `check`'s probes
- `src/acme.rs`: Let's Encrypt certificates by DNS-01 through Knot
- `src/miab.rs`: Mail-in-a-Box migration (users, aliases, Maildir, Nextcloud DAV)
- `tests/make_miab_fixture.py`: builds a synthetic Mail-in-a-Box data directory
- `site/`: the posthold.org home page, served by Posthold as a website (`site/README.md`)

Builds with Rust 1.98 or newer (required by Stalwart's crates).

## Known limitations

- **Mail forwarded from `postmaster@` fails SPF at the admin's mailbox.**
  Stalwart 1.3.0 does not rewrite the envelope sender (SRS), so a forwarded
  message arrives only if its sender signed it with DKIM, as Gmail's and
  Microsoft's DMARC reports are. Spam sent to `postmaster@` is forwarded too,
  from this server's IP.
- **Governance mode can be bypassed.** A key allowed to bypass governance
  retention can delete locked backups. Where the provider's keys cannot be
  limited, that includes the key on this server.
- **Restore needs a fresh server.** It does not merge into a running
  install.

## License

Posthold is free software under the [GNU Affero General Public License,
version 3](LICENSE) (`AGPL-3.0-only`). Its release binary includes Stalwart's
crates, which are under the same license. The panel's fonts are under the SIL
Open Font License 1.1; their licenses are in `assets/fonts/`.

To report a security problem, see [SECURITY.md](SECURITY.md).
