<div align="center">

<img src="docs/mascot.svg" alt="The Posthold mascot: a pigeon carrying a mailbag" width="180">

# posthold

**Your own mail server, in one command.**

Posthold turns a fresh Debian 13 server into a complete mail host, and keeps it
that way.

Running your own mail usually means piecing together a mail server, DNS,
certificates, spam filtering and backups, then noticing yourself when one
breaks. Posthold sets them all up together, checks them every night and tells
you what to fix.

[Website](https://posthold.org) · [Guide](docs/guide.md) · [Releases](https://github.com/zkanda/posthold/releases)

</div>

![The panel's status page: problems first, in plain words, with the command that fixes each](docs/screenshots/status-problems.png)

Inspired by [Mail-in-a-Box](https://mailinabox.email), which showed that
running your own mail can be one command and a set of sane defaults. Posthold
tries that idea on a different stack.

## What you get

- **Mail, calendars and contacts** for your domains, with
  [Stalwart](https://stalw.art). Phones and laptops set themselves up.
- **Webmail** in the browser, with [Bulwark](https://github.com/bulwarkmail/webmail).
- **Its own nameserver**, [Knot DNS](https://www.knot-dns.cz), signing your
  domains with DNSSEC.
- **A website per domain**: upload static files over SFTP, with HTTPS from
  Let's Encrypt.
- **Backups that survive**: nightly encrypted snapshots on the server and in
  an S3 bucket with object lock, and a one-command restore onto a new server.
- **A panel that tells you what's wrong**, at `admin.<your domain>`, and a
  nightly mail when something changes.
- **One settings file**, `posthold.toml`: `apply` makes the server match it,
  `check` reports what drifted.

## What you need

- A fresh server running Debian 13 on x86_64, with a public IPv4 address. A
  small one will do: Stalwart idles at about 200 MB of memory.
- Outbound port 25 open. Many cloud providers block it until you ask.
- A domain, at a registrar that lets you set glue records, nameservers and a
  DS record.
- An S3 bucket with object lock, for the off-site copy (optional, but
  recommended).

## Install

On the server, as root:

```
cd /tmp
curl -fsSL --remote-name-all \
  https://github.com/zkanda/posthold/releases/latest/download/posthold-x86_64-linux \
  https://github.com/zkanda/posthold/releases/latest/download/posthold-x86_64-linux.sig
echo 'posthold ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPMSGkTNRsBF9QmyOiOWeJw8Y3/bHKL8URQgEY70GaNJ' > posthold.signers
ssh-keygen -Y verify -f posthold.signers -I posthold -n posthold-release \
  -s posthold-x86_64-linux.sig < posthold-x86_64-linux &&
chmod +x posthold-x86_64-linux
./posthold-x86_64-linux install    # copies itself to /usr/local/bin/posthold
```

`ssh-keygen -Y verify` checks the release against Posthold's signing key,
which is in these commands and in the binary; `posthold upgrade` checks each
new release the same way.

Install asks five questions (hostname, primary domain, admin email, IPv4,
optional IPv6), then prints the glue records and nameservers to set at your
registrar, and the reverse DNS to ask your hosting provider for, and waits for
you. When it finishes, it runs a full check and ends with the next steps: the
panel's address, the backup password to store, and the DS record that turns on
DNSSEC. Every step can be run again if one fails.

![posthold install, start to finish: five questions, the records to set at the registrar and hosting provider, the install steps, a short check, and the next steps with the panel, the backup password and the DS record](docs/screenshots/install.gif)

*Recorded on the [test bed](tests/bed/README.md), where the registrar step is
instant and Stalwart is already downloaded. A real install takes a few minutes
more.*

Then open `https://admin.<your domain>` and sign in with the admin account.
[What install does, step by step](docs/guide.md#what-install-does).

## Upgrade

```
posthold upgrade
```

It backs up first, installs the newest release, then runs `posthold apply`.

## Coming from Mail-in-a-Box

`posthold migrate` imports a Mail-in-a-Box server's users (with their
passwords), aliases, mail, calendars and contacts. Run it again after the
switch to bring over mail that arrived in between.
[How to move](docs/guide.md#moving-from-mail-in-a-box).

## Status

**Early software.** It runs mail.posthold.org, and changes to the system it
sets up are tested end to end in a Debian 13 test bed. Expect changes between releases,
and read the release notes before upgrading. See the
[known limitations](docs/guide.md#known-limitations).

Missing something you rely on, or found a bug? [Open an issue](https://github.com/zkanda/posthold/issues).

## Documentation

- [Running Posthold](docs/guide.md): commands, the panel, websites, DNS
  records, backups and restore, files.
- [Design](docs/design.md): how it works and why.
- [Security](SECURITY.md): how to report a vulnerability.
- [Working on Posthold](AGENTS.md): building, testing and the rules the code follows.

## License

Posthold is free software under the [GNU Affero General Public License,
version 3](LICENSE) (`AGPL-3.0-only`). Its release binary includes Stalwart's
crates, which are under the same license. The panel's fonts are under the SIL
Open Font License 1.1; their licenses are in `assets/fonts/`.
