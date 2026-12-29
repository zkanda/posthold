# Running Posthold

The operator's guide: what Posthold sets up, and how to use and look after
it. To install it, see [Install](https://posthold.org/#install) on
posthold.org.

- [The commands](#the-commands)
- [What install does](#what-install-does)
- [SSH and blocked addresses](#ssh-and-blocked-addresses)
- [Encryption between mail servers](#encryption-between-mail-servers)
- [The panel](#the-panel)
- [Websites](#websites)
- [Adding a domain](#adding-a-domain)
- [Custom DNS records](#custom-dns-records)
- [IPv6](#ipv6)
- [Backups](#backups)
- [Moving from Mail-in-a-Box](#moving-from-mail-in-a-box)
- [Files](#files)
- [Known limitations](#known-limitations)

## The commands

```
posthold install              set up this server; asks five questions
posthold apply                make the system match /etc/posthold/posthold.toml
posthold check                report drift, DNS, delegation, reachability and disk
posthold validate             check posthold.toml after editing it; changes nothing
posthold migrate <user-data>  import a Mail-in-a-Box /home/user-data
posthold unblock <address>     let an IP address that Stalwart blocked connect again
posthold backup setup         add an off-site copy in an S3 bucket with object lock
posthold backup               back up now (the nightly timer runs this)
posthold restore              rebuild a fresh server from its newest backup
posthold panel                the panel, behind nginx (run by systemd)
posthold renew                order due certificates (the hourly timer runs this)
posthold report               mail the admin when check's problems change (nightly)
posthold queue                run the panel's requests (run by systemd)
posthold upgrade              back up, install the newest release, then apply
posthold --version            print the version and the pinned Stalwart version
```

`posthold.toml` is the desired state. Change it, then run `posthold apply`;
`posthold check` reports anything that drifted. That includes what Posthold
sets in Stalwart and Stalwart's web UI can change: the listeners and their
addresses, how mail goes out (IPv4 only, or IPv4 then IPv6 with `ipv6`),
the webmail at `/webmail`, and Stalwart's own
scheduled backup, which stays off. `apply` puts each back, except a listener
someone deleted: add that one again in Stalwart's web UI, with the same name.

It also checks what only your
hosting provider or registrar can fix: the reverse DNS of the server's
address, that it reaches other mail servers on port 25, each domain's
nameservers, glue and DS record as the parent zone (`.org`, say) holds them,
and that the disks holding mail and backups are less than 85% full.

`check` compares the active nftables table with Posthold's rules, including
the default policy and the SSH ports. If the SSH daemon is installed and
`sshd -T` fails, correct that error before applying firewall changes.
Posthold also checks whether systemd still needs to read a changed unit,
restart a service or reload nginx or Knot. Run `posthold apply` to finish an
interrupted change.

### One change at a time

Commands that change the server (`install`, `apply`, `backup`,
`backup setup`, `restore`, `renew`, `migrate`, `upgrade`, and the panel's
changes) run one at a time. A second one prints `posthold: waiting for
another posthold command to finish` and starts when the first is done.

Edit `posthold.toml` by hand only when no other command is changing it.
The panel validates a change before saving it. If `apply` fails after the
save, the new settings stay in the file. Some changes may already be live.
Correct the problem shown in the panel and run `posthold apply` again.
To undo the request, edit the settings and apply them again. Removing a
domain from the file preserves its mailboxes in Stalwart.

Every night at 04:30, after the backup, `posthold report` runs the checks
and mails the admin email when the problems differ from the last mail: new
ones, or an all-clear once they are gone. A night with no change sends
nothing.

## What install does

1. Checks: root, Debian 13, x86_64, systemd, not installed yet, and outbound
   port 25 (it greets Gmail's or Outlook's mail server). Refuses otherwise.
2. Asks: hostname, primary domain, admin email, public IPv4 (a private,
   shared or reserved address is refused), and public IPv6 (the one this
   server has, if any, is the default; `none` for IPv4 only; see IPv6).
   Prints the glue records and nameservers to set at the registrar right away,
   and the reverse DNS (PTR) each address needs from the hosting provider,
   with whether it is already set. Then waits for Enter: delegating later
   leaves the registrar's placeholder records in resolver caches, which
   delays DKIM and Let's Encrypt.
3. Copies itself to `/usr/local/bin/posthold`, then installs Debian packages:
   knot, nftables, unattended-upgrades. apt's output shows only if it fails.
4. Generates the TSIG key Stalwart signs its DNS updates with.
5. Downloads Stalwart 1.4.0 and verifies its pinned SHA-256.
6. Writes the nftables ruleset (25, 53, 80, 443, 465, 993 and sshd's ports)
   as its own table, `inet posthold`. Other tables already loaded, such as
   Docker's or fail2ban's, stay; but `/etc/nftables.conf` is Posthold's, so
   rules of your own that only that file loaded at boot are gone after a
   reboot. Load those from a file of your own instead. The ports are for
   traffic to this server: Posthold does not filter forwarded traffic, so
   if you turn on IP forwarding, add forward rules of your own. Also writes
   daily security upgrades, and `stalwart.service`; sets the system hostname and its `127.0.1.1` line in `/etc/hosts`, and tells cloud-init to keep both.
7. Renders `knot.conf`, restarting Knot when its listen settings change, and
   creates each zone with SOA, NS, A and, with IPv6, AAAA records through
   Knot's control socket.
8. Starts Stalwart in bootstrap mode on loopback and completes its setup
   through Stalwart's API.
9. Publishes Stalwart's default record types and TLSA (CAA is Posthold's own;
   the DKIM2 policy is not published), has other servers encrypt (see
   Encryption between mail servers), makes `postmaster@` each domain a list forwarding to
   the admin email, sends mail over IPv4 only (with IPv6: IPv4, then IPv6
   from that address), installs Bulwark at
   `/webmail` from a checked copy, removes the POP3 and ManageSieve listeners and stops advertising
   them (SRV records, autoconfig), binds HTTP to loopback and HTTPS to
   `127.0.0.1:8443` behind nginx, restarts Stalwart, and deletes SRV
   records from Knot that Stalwart no longer generates.
10. Writes `/etc/posthold/posthold.toml`, creates each website's directory,
    orders the websites' certificates, installs nginx, writes
    `/etc/nginx/nginx.conf`, and starts nginx, the panel and the hourly
    renewal timer (see Websites).
11. Waits up to a minute for a DKIM key to become active, takes the first
    backup, and runs `check`, printing a count and only what needs you
    (`posthold check` prints every line).
12. Ends with the next steps: the panel's address and how to sign in, the
    backup password to store, the delegation again, and the DS record with
    when to add it (24 to 48 hours after the nameserver change).

Every step is idempotent: a failed install can be run again.

Before the last `apply`, install turns off password sign-in over SSH, if root
already has an SSH key (see SSH and blocked addresses).

## SSH and blocked addresses

`install` and `restore` make SSH accept keys only, in
`/etc/ssh/sshd_config.d/00-posthold.conf`. They do it only when root can
already sign in with a key from `/root/.ssh/authorized_keys`. A key with
options in front, such as the `command=` some cloud images put there, doesn't
count. Otherwise they leave SSH alone and say so. If you sign in as another
user with a password, give that user a key first.

`apply` and `upgrade` never change this. On a server that still accepts
passwords, `posthold check` warns and prints the command that turns them off.
Keep the session you have open while you try a new one. To accept passwords
again, delete the file and run `systemctl reload ssh`.

Addresses that keep trying are blocked without fail2ban:

- **Mail, webmail and the panel:** Stalwart blocks an address after repeated
  failed sign-ins, or when it scans for weak spots, with no end date. For IPv6
  it blocks the whole /64 network. The list is in Stalwart's own admin. If the
  blocked address is yours, run `posthold unblock <address>` over SSH, after
  you stop the device that caused it.
- **SSH:** Debian 13's OpenSSH refuses an address for a while, up to ten
  minutes, when it keeps failing.

## Encryption between mail servers

Servers that send mail here are told to use encryption, and to check that
they reached this very server:

- **MTA-STS**, which Gmail and Outlook follow: a policy at `mta-sts.<domain>`,
  enforced.
- **DANE:** TLSA records, signed with DNSSEC. They count once the domain's DS
  record is at the registrar.

A server that follows either one holds its mail back and tries again when the
certificate is missing, expired or wrong. So don't ignore a `FAIL` about the
certificate for the server's name. Servers that follow neither deliver as
before.

Posthold sets this up in Stalwart: certificates keep their key when they
renew, so the TLSA records stay valid, and the certificate for the server's
name is the default. While that name has no certificate but another domain
does, the policy goes to testing mode, so no mail is held back; the hourly
renewal enforces it again.

## The panel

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
- **DNS records:** your own records for each domain, to add and delete,
  and the records Posthold and Stalwart keep for you, read only. A change
  is saved to `posthold.toml` and applied at once; if `apply` fails, the
  file and the server go back as they were, and the page says why. A name
  and type Posthold or Stalwart uses is refused, as is the panel's own name.
- **Websites:** each domain's site: whether your upload or the placeholder
  shows, its certificate and days left (or why it is self-signed), its
  folder and the command to upload into it, and "Retry certificate now".
  "Add a domain" adds one to `domains` in `posthold.toml` and applies it at
  once (see Adding a domain). Below, which program answers each name on
  port 443.
- **Backups:** each copy and how its latest run went, what the latest
  check found wrong, and recent runs. "Back up now", and a switch for the
  copy on this server (not while it is the only copy). Bucket settings and
  restore stay on the command line.
- **Webmail, Users, Account:** links to Stalwart's webmail, its
  administration (users, aliases, quotas) and your own account.

![The status page in dark mode, with every check passing](screenshots/status-clear-dark.png)

A sign-in lasts 12 hours. Signing out ends it in every browser you are
signed in with. Taking away someone's administrator rights in Stalwart ends
their sign-in at the latest 12 hours later. The panel is `posthold panel`
(`posthold-panel.service`): it runs as the unprivileged `posthold-web` user,
answers nginx on `/run/posthold/panel.sock` and binds no port. It asks root to
run checks and changes through a queue, and changes nothing itself.

In Stalwart's administration, items with a lock icon are Enterprise
features: tenants, tracing, the metrics dashboard, alerts, AI, archived
items, branding and a few fields on free pages. They need a paid license.
Posthold doesn't use them, and you can leave them alone. Stalwart 1.3.1
has no setting to hide them.

## Websites

nginx, Debian's package, owns ports 443 and 80. Posthold writes all of
`/etc/nginx/nginx.conf` from `posthold.toml`, plus a small drop-in for
nginx's unit (it restarts nginx after a crash); don't edit them, since `apply`
overwrites them and `check` reports the difference. nginx reads no other site
files (`sites-enabled`, `conf.d`). On port 443 it reads the server name a
client asks for before decrypting anything:

```
port 443 ──name──┬─ the hostname, autoconfig.*, autodiscover.*,  ─▶ Stalwart, 127.0.0.1:8443
                 │  mta-sts.*, ua-auto-config.*, unknown or none     still encrypted, PROXY header
                 ├─ <domain>                                     ─▶ /var/lib/posthold/www/<domain>
                 ├─ www.<domain>                                 ─▶ 308 to https://<domain>
                 └─ admin.<primary domain>                       ─▶ the panel
port 80  ────────── any name above                               ─▶ 308 to https; 404 for others
```

Mail, webmail and Stalwart's admin are untouched: their connections pass
through and Stalwart terminates TLS with its own certificate. The PROXY header
gives Stalwart the client's real address. With `ipv6` set, nginx listens on
IPv6 too.

Each domain gets a website. To publish one, upload its files to
`/var/lib/posthold/www/<domain>/` over SFTP or rsync as root; `index.html` is
the home page. Files must be readable by everyone (mode 0644, folders 0755):
nginx's workers run as `www-data` and cannot read private files, even
root's. Symlinks are not followed (they answer 403), so upload what a link
points to instead. The panel's Websites page shows an rsync command that does
both. Until there is an `index.html`, `/` shows a placeholder page. Files are
served as they are: no scripts run, only GET and HEAD are answered, and
dotfiles (`.git`, `.env`) are never served. A domain that is also the mail
hostname gets no website.

Certificates come from Let's Encrypt, one per domain covering `<domain>` and
`www.<domain>`, proved with a DNS record that Posthold writes into Knot (no
port 80 challenge). They are ordered once the domain's nameservers point to
this server. Until then, and if ordering fails, the site uses a self-signed
certificate: browsers warn, then show it. `posthold-renew.timer` runs
`posthold renew` hourly; it renews with a third of the lifetime left and
reloads nginx. `check` fails when a certificate has a sixth of its
lifetime left, when one is missing although the domain is delegated, and when
a site does not answer with its stored certificate.

Stalwart orders its own certificates: one for the server's name, which mail
clients see, and one per other domain, for `autoconfig`, `autodiscover` and
`mta-sts` there. Those wait for the nameservers too. `apply` and the hourly
renewal turn them on, Stalwart renews them, and `check` has a line for each.

The certificates' keys are root's alone: nginx's master process reads them.
The panel sees read-only copies of `posthold.toml`, the websites and the
certificates (not the keys); Stalwart's and Knot's data are hidden from it.
`apply` creates its user and lets its group read the certificates and the
panel's files; `check` fails if that drifts. After a change to
`posthold.toml`, run `posthold apply`: it rewrites `nginx.conf`, reloads
nginx, and restarts the panel so it reads the new file.

Limits, each explained in `nginx.conf`: 10 seconds to start TLS, 20 seconds
to send a request's headers or each part of its body, 30 to take each part of
an answer, kept-alive connections closed after 60 idle seconds, and at most
64 requests at once from one address (256 connections on port 443, Stalwart's
included). Connections passed to Stalwart may stay silent for an hour, for
webmail's push and IMAP IDLE.

### Logs

nginx logs to `/var/log/nginx`, rotated daily and kept for 14 days by Debian's
`/etc/logrotate.d/nginx`:

- `access.log`: every request nginx answers itself (websites, redirects, the
  panel, port 80), in nginx's "combined" format with the name asked for in
  front. The panel's lines leave out the query string: the sign-in's return
  carries a one-time code in it.
- `stream.log`: one line per connection on port 443, Stalwart's included:
  the client's address, the name it asked for, where it went, and the bytes
  each way. Requests to Stalwart are encrypted, so they aren't in
  `access.log`; Stalwart logs them itself.
- `error.log`: nginx's own errors.

Both access logs keep client addresses for 14 days.

## Adding a domain

Add it on the panel's Websites page, or add it to `domains` in
`posthold.toml` and run `posthold apply`. Either way it gets a zone in Knot,
mail in Stalwart (with `postmaster@` forwarding to the admin email) and a
website.

- **A domain of its own** (`example.net`): at its registrar, set the
  nameservers to `ns1.<hostname>` and `ns2.<hostname>`; its card on the
  Websites page shows them until resolvers see them. No glue records: those
  are only for the hostname's own domain. Mail signing and the certificate
  follow within a day. Add the DS record from `posthold check` (or the Status
  page) 24 to 48 hours after the nameserver change.
- **A domain inside a hosted one** (`lists.example.org`): it is served from
  its parent's zone, so there is nothing to do at a registrar.

The panel refuses a name already listed, the names Posthold uses for this
server (the hostname, `ns1`, `ns2`, the panel, `www.` and Stalwart's names),
and a parent of a hosted domain. A hostname or domain may be at most 222
characters long: Posthold and Stalwart put names such as
`_acme-challenge.ua-auto-config.` in front of it, and a name stops at 253.
A hostname that is not also a domain may be 237: only `ns1.`, `ns2.` and
`_acme-challenge.` go in front of it.
Removing a domain is done in `posthold.toml` only.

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
publishes: the A records (and, with `ipv6`, the AAAA records) of each
domain, its `www`, the panel's `admin`, the hostname, `ns1` and `ns2`; the mail records (MX, SPF, DKIM, DMARC, MTA-STS, TLS-RPT, SRV,
autoconfig); and a CNAME beside other records. A TXT record next to
Stalwart's SPF at a domain is fine, unless it is a second SPF record.
Choose a TTL from 60 through 86400 seconds. Use the same TTL for every
value with the same name and type. Editing only the TTL updates a set of
custom records when Posthold added every value in the set.
A TXT beside SPF shares Stalwart's TTL.
If a matching value was already in Knot, Posthold leaves its TTL alone
and keeps the value when you remove its table.
Removing a table and running `apply` removes the value Posthold added.

`check` compares actual mail record values. An unrelated verification TXT
cannot stand in for SPF. If a mail record is missing or differs, `apply`
asks Stalwart to publish it again. Publication runs in the background.
Run `posthold check` again to confirm that Knot serves the new value.

## IPv6

Without `ipv6` in `posthold.toml`, Posthold sends mail over IPv4 only and
publishes no AAAA records. Mail and DNS still answer on IPv6 if the server
has it. With it:

```
ipv4 = "203.0.113.10"
ipv6 = "2001:db8:1234::1"   # this server's public IPv6 address
```

- Every name with an A record from Posthold gets an AAAA record beside it:
  the hostname, `ns1`, `ns2`, each domain, its `www`, and the panel.
- Stalwart sends over IPv4 first, then IPv6 from that address, for
  receivers it cannot reach over IPv4.
- SPF needs no change: Stalwart's records say `mx` and `a`, which cover the
  AAAA records.
- `check` reports that the address is on this server, and that its reverse
  DNS (PTR) is the hostname.

Before you add it, ask your hosting provider to set the reverse DNS of the
IPv6 address to the hostname. Gmail refuses mail sent over IPv6 from an
address without it, and `check` fails until it is there. Then add the line,
run `posthold apply`. At the registrar, add IPv6 glue records beside the
IPv4 ones: `ns1.<hostname>` and `ns2.<hostname>`, both to the IPv6 address;
`apply` prints that step. Without them the domain still resolves, over IPv4.

Removing the line and running `apply` removes the AAAA records and sends
over IPv4 only again; `apply` then reminds you to remove the IPv6 glue.

## Backups

Every night, one encrypted [restic](https://restic.net) snapshot, written by
rustic's library, into two repositories: one on this server (on by default),
and one in an S3 bucket once `posthold backup setup` has run. A snapshot holds mail,
calendars, contacts, accounts and settings (Stalwart's own backup), the
signed zones and DNSSEC keys (Knot's zone backup), Posthold's configuration,
the Stalwart administrator credentials, the DNS update key and the websites.
Snapshots also keep the history of custom DNS values, migrations and
unfinished DNS challenges. Restoring an older snapshot cannot recover
history that it never saved. A restored server orders new certificates.

A failed status read during a Stalwart backup is retried.
The whole wait can last up to six hours.

If a panel change saved a new domain before `apply` stopped, the nightly
backup can still save the existing zones and the new settings.
The backup log names each pending zone. Run `posthold apply` to finish
adding it. Restore creates pending zones after restoring the existing
zones and their signing keys.
If Knot lists a zone without loaded data, the backup stops.
Check Knot, run `posthold apply` and retry `posthold backup`.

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

Install creates the repository password, takes the first backup, and prints
the password once, among its next steps at the end. **Store the password outside this server**: without it the backups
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
Use HTTPS. Plain HTTP is accepted only for literal IPv4 addresses in
private networks (RFC 1918), loopback or `100.64.0.0/10` (including Tailscale).
Before upgrading, switch any other HTTP endpoint, including a link-local
address, to HTTPS so Posthold can load the configuration.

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
IPv4 and IPv6 (the default is the address this server has, never the old
server's), and takes a first backup. DKIM and DNSSEC keys come back, so the DS
record does not change; if the address changed, it prints the glue records
to update at the registrar.

After an attacker deletes or overwrites backups in the bucket, the locked
versions are still there. Copy the repository as it was before the attack,
then restore from the copy, for example with rclone:

```
rclone copy --s3-version-at "2026-12-20 03:00" remote:BUCKET/posthold /srv/backup
posthold restore    # answer /srv/backup
```

## Moving from Mail-in-a-Box

`posthold migrate` imports a Mail-in-a-Box data directory (`/home/user-data`)
into a running Posthold server: users with their passwords, aliases and
catch-alls, mail with its folders and flags, and Nextcloud contacts and
calendars, without inviting anyone to their events again. It reports what it
leaves behind: send-only aliases and permitted senders, mail filters,
two-factor secrets (users enroll again in Stalwart), custom DNS records (they
belong in `posthold.toml`) and the old DKIM key. Events in Nextcloud's trash
and calendars subscribed to elsewhere stay behind too.
An alias with several destinations becomes a mailing list, whose members
can no longer send as it, and forwarding to outside addresses fails SPF
(see Known limitations).

### The steps

1. Install Posthold on a new server with the same domains. Give it a new name,
   such as `mail.<domain>` when the old server is `box.<domain>`: see The old
   server's name.
2. Copy `/home/user-data` from the old server and run
   `posthold migrate /path/to/user-data`.
3. On every phone and computer, remove the contacts and calendars that sync
   with the old server: see Contacts and calendars.
4. At the registrar, point the nameservers and glue records at the new
   server, and set the DS record `posthold check` prints.
5. Once the old nameservers have expired from caches, copy and run
   `posthold migrate` again. Reach the old server by its IP address: its name
   leads to the new one now. This brings over the mail, contacts and events
   that are new on the old server, and leaves alone what it already imported:
   what users changed, moved or deleted on the new server stays that way.
   Changes made on the old server to something already imported don't come
   over.
6. Send a mail from an outside address, such as Gmail, to each domain, and
   reply to it.
7. After a week at least, once nobody uses the old name, remove its records in
   the panel, under DNS.

### The old server's name

Other mail servers can go on using the old name for a day or more after the
nameservers change, and would return mail if it led nowhere. So `migrate`
reads the name from the copied certificate, adds `[[record]]` tables that
point it at this server, and runs `apply`. If it can't tell the name, or its
domain is not hosted here, `migrate` says what to do instead.

At the old name:

- **Mail** arrives, also from servers that insist on encryption: the MTA-STS
  policy names the old server too. Mail apps set up with it go on working, on
  ports 993 and 465.
- **Webmail** moves to `https://<hostname>/webmail/`.
- **Contacts and calendars** stop syncing until they are set up again. Nothing
  is deleted from the devices by this server.

Any name an A, AAAA or CNAME `[[record]]` points at this server is answered
this way. Port 443 refuses every other name it doesn't know.

If the old name is itself one of your mail domains, it has a website here
instead, and webmail is only at the hostname.

### Contacts and calendars

Mail-in-a-Box kept them in Nextcloud, at an address that Posthold doesn't
have. `migrate` imports them, but each device needs its account set up again.
If someone added contacts or events after the last copy, export those first.

- **Thunderbird, contacts:** in the Address Book, right-click a book and open
  Properties. If its address has the old server's name, delete the book. Then
  add a CardDAV address book.
- **Thunderbird, calendars:** do the same in the calendar list. If it asks,
  choose Unsubscribe, not Delete. Then add a calendar on the network.
- **Phones:** remove the old CardDAV, CalDAV or Exchange account, then add
  CardDAV and CalDAV accounts.

The new ones use the server `https://<hostname>`, the full email address and
the mail password.

**If the new server keeps the old one's name,** remove the old accounts before
the nameservers change. Their requests go to Stalwart, which takes them for an
attack and blocks the address they come from. Everyone behind that address
then loses webmail and mail. See the next part.

### Webmail and mail stop at one place, and work elsewhere

Stalwart has probably blocked that address. A device there still syncs with
the old server, or has an old password.

1. Remove the old account from the device, or it is blocked again.
2. Find the address: open a "what is my IP" page from that network.
3. On the server, run `posthold unblock <address>`.

## Files

| Path | Owner |
| --- | --- |
| `/etc/posthold/posthold.toml` | the admin |
| `/etc/posthold/stalwart.tsig`, `stalwart-admin.toml`, `backup.toml`, `acme-account.json` | posthold (root only) |
| `/var/lib/posthold/www/<domain>/` | the admin: each website's files |
| `/var/lib/posthold/certs/` | the websites' certificates (root's, readable by the `posthold-web` group) and their keys (root only) |
| `/var/lib/posthold/migrated.json` | what `posthold migrate` already imported, so a repeat run leaves it alone |
| `/var/lib/posthold/custom-records.json`, `last-report` | which custom record values Posthold added, and the problems in the last report mailed |
| `/var/lib/posthold/panel/` | the panel's cookie key, its latest check, the latest backup runs, its requests' results (root's, readable by the `posthold-web` group), its request queue and its record of sign-outs (both owned by `posthold-web`) |
| `/etc/systemd/system/posthold-backup.{service,timer}`, `posthold-panel.service`, `posthold-renew.{service,timer}`, `posthold-report.{service,timer}`, `posthold-queue.{path,service}` | generated by posthold |
| `/var/backups/posthold` | the local backup repository (root only) |
| `/var/cache/posthold/rustic` | the backup repositories' index cache |
| `/etc/knot/knot.conf`, `/etc/nginx/nginx.conf`, `/etc/systemd/system/nginx.service.d/posthold.conf`, `/etc/nftables.conf`, `/etc/systemd/system/stalwart.service` | generated by posthold |
| `/var/log/nginx/` | nginx's logs |
| `/usr/local/bin/stalwart`, `/etc/stalwart/`, `/var/lib/stalwart/` | Stalwart; `/var/lib/stalwart/tmp` holds its unpacked web apps |
| `/usr/local/share/posthold/` | the webmail bundle, checked against its pinned SHA-256 |

## Known limitations

- **No removing a domain from the panel.** Remove it from `domains` in
  `posthold.toml` over SSH and run `posthold apply`. This withdraws the
  website and removes a standalone zone from the served configuration.
  Stalwart retains the domain and its mail. A subdomain can still have
  records in its parent zone. Check those records before reusing the name.
- **One nameserver.** `ns1` and `ns2` are both this server, so DNS for
  your domains is down whenever it is.
- **Forwarding to another provider fails SPF.** This covers `postmaster@`
  and any alias or list with an outside address, such as one that forwards
  to Gmail. Stalwart 1.4.0 does not rewrite the envelope sender (SRS) and
  signs only its own users' mail with DKIM. So a forwarded message arrives
  only if its sender signed it with DKIM, as Gmail's and Microsoft's DMARC
  reports are; Gmail refuses the rest. Spam sent to these addresses is
  forwarded too, from this server's IP.
- **Members of a list can't send as it.** A user can send from their own
  addresses and from those of a Stalwart group they belong to, but not
  from a mailing list's. Make the address an alias on one user, or a group
  (its mail then goes to a shared folder, not each member's inbox).
- **Governance mode can be bypassed.** A key allowed to bypass governance
  retention can delete locked backups. Where the provider's keys cannot be
  limited, that includes the key on this server.
- **Records removed by older releases may come back.** Debian's Knot 3.4
  stored some removals made by Posthold 0.0.14 and older in a form it can
  lose when it restarts. `posthold check` warns while Knot still holds any
  (`a Knot restart may serve removed records again`); until they are
  repaired, avoid restarting Knot or the server. Removals made now are kept.
- **Restore needs a fresh server.** It does not merge into a running
  install.

## Found a problem?

[Open an issue](https://github.com/zkanda/posthold/issues/new) with
`posthold --version`, the command you ran and what it printed. `posthold
check`'s output helps too; it names your domains and addresses, so edit out
what you'd rather not publish. A security problem goes
privately instead: see
[SECURITY.md](https://github.com/zkanda/posthold/blob/main/SECURITY.md).
