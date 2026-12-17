# Posthold: design

> Moved here from the claude.ai design doc (revision 98) on 17 December 2026. This file is now the working copy: change it in the same pull request as the code it describes.

Dec 16, 2026 · @Zakatell

## Summary

Posthold turns a fresh Debian 13 server into a complete mail host with one command: Stalwart for mail, calendars and contacts, Knot DNS as its own signed nameserver, and Bulwark for webmail. It offers the same experience as Mail-in-a-Box, but with three upstream programs instead of about a dozen.

Two principles decide every design question:

- **End-to-end typing.** All Posthold code is Rust. Every value that crosses into Stalwart, Knot or the OS is built from a compile-time type, and parsed back into one. Posthold never handles hand-written config text.
- **One way.** Each task has exactly one supported path. Posthold has no flags for alternatives, no optional backends and no second interface for the same job.

Goals:

- One command from a blank server to sending and receiving signed, encrypted mail.
- The server is the authoritative, DNSSEC-signed nameserver for every hosted domain.
- Nightly checks that tell the admin exactly what is wrong and what to do about it.
- Encrypted off-site backups, with a tested restore.

Non-goals:

- Other operating systems, Docker images or clusters.
- External DNS providers. Knot is the only DNS server.
- A second user manager. Stalwart's WebUI manages users, aliases and two-factor sign-in; the Posthold panel links to it.

## Architecture

*Box architecture: Posthold, Stalwart, Knot, 2 typed interfaces*

```
            Internet: mail clients, browsers, other servers
               │ 25 465 993           │ 443 80             │ 53
               ▼                      ▼                    ▼
        ┌─────────────┐  pass-  ┌───────────────┐    ┌───────────┐
        │  Stalwart   │◀─through│ posthold serve│    │   Knot    │
        │ 25 465 993, │ +PROXY  │ panel, sites  │    │  DNSSEC   │
        │ local https │         └───────────────┘    └───────────┘
        └─────────────┘                                  ▲    ▲
          ▲     │       RFC 2136 updates, TSIG           │    │
          │     └────────────────────────────────────────┘    │
          │ JMAP registry                    control socket   │
          │ (typed)                                  (typed)  │
        ┌─┴────────────────────────────────────────────────────┴─┐
        │ posthold CLI: install apply check backup restore renew │
        └───────────────────────────┬────────────────────────────┘
                 reads ▲            │ backup
        posthold.toml ─┘            ├──▶ local copy /var/backups/posthold
        (admin or panel)            └──▶ S3 bucket with object lock
```

The admin edits only `posthold.toml`. The `posthold` CLI turns it into registry calls to Stalwart and control-socket transactions to Knot. Stalwart publishes its own records to Knot as TSIG-signed updates. Posthold backs up all three programs to this server and to one S3 bucket.

The `posthold serve` daemon owns ports 443 and 80. It passes mail hostnames through to Stalwart and serves the panel and websites itself (Panel and websites, below).

## Typing model

One typed file, `/etc/posthold/posthold.toml`, is the desired state, and `posthold apply` is the only command that changes the system. `apply` parses the file into a typed `Config` and reads the live state of each component back into the same types. It then diffs the two and writes only the differences. A malformed file, an unknown key or an impossible value fails at parse time, before anything is touched.

```rust
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    hostname: Fqdn,          // mail.example.com
    ipv4: PublicIpv4,
    ipv6: Option<PublicIpv6>, // none: mail over IPv4 only
    admin_email: Email,
    domains: Vec<Fqdn>,      // first one is the primary domain
    backup: Backup,          // local copy, optional S3 bucket
}
```

External secondary nameservers are planned and not yet in `Config`.

| Boundary | Type source | Wire | Checked when |
| --- | --- | --- | --- |
| Admin → Posthold | `Config` (Posthold) | TOML | Parse |
| Posthold → Stalwart | `registry` crate (Stalwart's own, pinned to the shipped Stalwart tag) | JMAP `x:` registry methods | Compile time; drift check on every `posthold check` |
| Posthold → Knot config | `KnotConf` (Posthold, only the options Posthold uses) | `knot.conf`, then `knotc conf-check` | Compile time + `conf-check` |
| Posthold → Knot records | `Record` / `Rdata` (Posthold) | Knot control socket (`knotc` transaction) | Compile time; commit or abort as one unit |
| Stalwart → Knot records | Stalwart's `dns-update` crate | RFC 2136 update with TSIG | Knot ACL limits record types |
| Posthold → firewall | `Ruleset` (Posthold) | `nft -f` | Compile time + `nft -c` |
| Checks → admin | One line per check: `ok`, `FAIL`, `warn`, `wait` or `info` | CLI output | Run time |

Stalwart's management types are generated Rust (`crates/registry/src/schema/structs.rs`, marked auto-generated), and the server deserializes those same structs. Posthold depends on that crate at the exact git tag of the Stalwart binary it installs, so a field Stalwart renames breaks the Posthold build, not a live server. As a result, every Posthold release supports exactly one Stalwart version.

The prototype found four rules for using the crate:

- **Rust 1.98 or newer.** Stalwart 1.3.1's dependencies need it.
- **Parse from JSON text, not from a parsed value.** Dates, IP addresses and ids deserialize from borrowed strings, so `serde_json::from_value` fails and `from_str` works.
- **Strip server-set properties before a create.** The types carry `createdAt` and `credentialId`, which Stalwart refuses in a create ("Cannot modify server set property").
- **Build without the `enterprise` feature.** The release binary sends three enterprise-only fields (`memberTenantId`, `directoryId`, `allowScimProvisioning`). Posthold leaves them at their defaults and never writes them, and the drift check lists them separately instead of failing.

The `registry` crate is licensed `AGPL-3.0-only OR LicenseRef-SEL`, so Posthold is AGPL-3.0.

## Install and lifecycle

The admin downloads one signed, static `posthold` binary and runs `posthold install`. It asks five questions (hostname, primary domain, admin email, public IPv4 address, public IPv6 address or none), writes `posthold.toml`, then runs the same `posthold apply` used for every later change.

1. **Preflight** refuses to continue unless the server runs Debian 13, has a public IPv4 address and can reach port 25 outbound. It reports, but does not block on, a missing reverse-DNS (PTR) record for either address.
2. **Delegation first.** After its questions, install prints the glue records and nameservers for the registrar and waits for Enter. Delegation needs only the hostname and addresses. Set later, resolvers keep the registrar’s placeholder records cached for hours; on the field test that delayed DKIM activation and the Let’s Encrypt certificate.
3. **Packages.** Posthold pins Stalwart and Bulwark in its release manifest and checks Stalwart's download against a pinned SHA-256. Knot comes from Debian 13, so it follows Debian's security updates.
4. **Secrets.** Posthold generates one TSIG key, `stalwart`, for Stalwart's DNS updates.
5. **Knot.** Posthold renders `knot.conf` from `KnotConf` and creates each zone through the control socket with SOA, NS and A/AAAA records. A zone with no zone file cannot be created by an RFC 2136 update (Knot answers SERVFAIL), so the control socket is the one way in for Posthold.

   The Debian package starts Knot with its own default config, which listens nowhere, and a reload does not open listening sockets. Posthold restarts Knot when the `server:` block changes, and whenever Knot does not accept TCP on port 53.
6. **Stalwart.** Posthold starts Stalwart in bootstrap mode and completes setup with one `x:Bootstrap/set` call: hostname, domain, RocksDB path, log path and the Knot `DnsServer`. Stalwart returns the admin credentials in the response. A restart leaves bootstrap mode.
7. **Webmail.** Posthold creates the Bulwark Lite `Application` under `/webmail` and runs the `UpdateApps` action.
8. **Listeners.** Posthold removes the POP3 and ManageSieve listeners, binds HTTP to `127.0.0.1:8080` for its own use, and restarts Stalwart. A reload does not apply listener changes; a restart does.

   Every domain publishes Stalwart’s default record list except CAA, which Posthold writes itself (DNS with Knot, below). Outbound mail goes over IPv4 only unless `posthold.toml` sets `ipv6`; see IPv6, below.
9. **Firewall and OS.** Posthold applies the nftables ruleset, enables unattended security upgrades and sets the system hostname from posthold.toml. On cloud images it also sets cloud-init’s preserve\_hostname, so a reboot keeps the name.
10. **Handoff.** Posthold repeats the delegation steps and prints the DS record with when to add it: 24 to 48 hours after the nameserver change. Sooner, resolvers still holding the old nameservers fetch DNSKEYs from the registrar’s servers, find none and reject the zone. Then it runs `posthold check`, which lists each DKIM key’s stage: mail is unsigned until a key is active.

| Command | Does |
| --- | --- |
| `posthold install` | First run only: preflight, the five questions, then `apply` |
| `posthold apply` | Reconciles the system with `posthold.toml` |
| `posthold domain add example.org` | Planned: edits `posthold.toml`, then `apply` |
| `posthold check` | Runs every status check and prints the report |
| `posthold backup` / `posthold restore` | Back up to this server and the bucket, or rebuild a fresh server from either |
| `posthold upgrade` | Installs the newest Posthold release, backing up first, then runs its `apply` |
| `posthold backup setup` | Adds the S3 bucket with object lock, then backs up |
| `posthold serve` | The daemon on ports 443 and 80, run by systemd |
| `posthold renew` | Orders due website certificates and refreshes CAA; an hourly timer runs it |
| `posthold report` | Mails `check`'s problems to `admin_email` when they changed; a nightly timer runs it |
| `posthold migrate <dir>` | Imports a Mail-in-a-Box data directory |

Upgrades move the whole server from one release to the next. A Posthold release pins exactly one Stalwart version (see the typing model), so upgrading Stalwart separately is unsupported.

`apply` installs the Stalwart version its release pins, and restarts Stalwart when it replaces the binary. So the new release's `apply` brings the new Stalwart.

`posthold upgrade` changes nothing until each step passes:
1. It reads the newest version from `releases/latest`. If this binary is that version, it stops.
2. It downloads the binary and its `.sha256`, and checks the digest.
3. It stages the binary beside `/usr/local/bin/posthold` and runs its `--version`, which must name the expected version.
4. It takes a backup. If the backup fails, it stops.
5. It renames the staged binary over the old one and runs the new binary's `apply`.

Releases are static files on posthold.org's website, served by `posthold serve`: `releases/latest` holds the version, and `releases/<version>/` the binary and its `.sha256`, as the release workflow writes them. The GitHub repository is private, so servers cannot download from it. The address lives in one place, `release.rs`. Integrity is the SHA-256 over HTTPS. Signing releases with a key compiled into the binary is the planned step before other people's servers upgrade from it.

`posthold install` ran end to end in a Debian 13 container under systemd in 53 seconds, and `posthold check` passed. A second `apply` changed nothing, and adding a domain to `posthold.toml` took one `apply`. Debian 13 ships Knot 3.4.6, which accepts every option Posthold renders, so CZ.NIC's own repository is not needed. A field test on a real server followed.

The field test on 16 December 2026 used a Hetzner Cloud server running Debian 13, `mail.posthold.org`, with the domain at Porkbun. Delegation and glue, reverse DNS, a Let’s Encrypt certificate on ports 25, 443, 465 and 993, and mail both ways with Gmail all passed. Stalwart retries ACME on its own: orders failed until the delegation existed, and the next scheduled retry succeeded with no restart.

| Finding | Cause | Fix (release) |
| --- | --- | --- |
| Stalwart’s DNS records never reached Knot | The Debian package started Knot with a config that listens nowhere; a reload opened no sockets | Restart Knot when `server:` changes or port 53 is closed (v0.0.2) |
| `check` missed that Knot was not listening | It read zones only through the control socket | Query SOA over UDP and TCP on loopback (v0.0.2) |
| CAA never published | The domain bootstrap creates lacks CAA, and `apply` compared only the DNS server | Enforce the full record list (v0.0.3) |
| Mail could leave over IPv6 | Stalwart’s MX route defaults to IPv4 then IPv6 | Route set to IPv4 only (v0.0.3); IPv6 again only with `ipv6` set (see IPv6) |
| System hostname kept the provider’s name | Install never set it | Set from `posthold.toml`; cloud-init told to keep it (v0.0.3) |
| Outbound mail unsigned for the first hours | DKIM keys stayed pending: resolvers cached the registrar’s records from before delegation | `check` lists each key’s stage; install asks for delegation first |
| Install sat silent for minutes after Done | The wait counted attempts, not seconds, and printed nothing | Real deadlines with progress lines; HTTP timeouts on calls to Stalwart (v0.0.3) |
| Let’s Encrypt refused every website certificate | Stalwart’s CAA record pinned only its own ACME account | Posthold owns CAA and pins both accounts (v0.0.7) |

A second test rebuilt the same server and installed v0.0.4 from scratch, with the delegation already in place. Knot listened on port 53 with no manual help. The Let’s Encrypt certificate arrived 22 seconds after install, against 40 minutes in the first test, and both DKIM keys were active within about 15 seconds, against 1 hour 40 minutes. Delegating before install is what made the difference. Two more findings came out of it: `postmaster@` did not exist, although DMARC, TLS-RPT and the CAA `iodef` all point to it; and Stalwart still advertised POP3, fixed as above.

A third test on 17 December 2026 upgraded the same server from v0.0.4 to v0.0.6 and turned on everything since: `posthold serve`, websites, the local backup and DNSSEC at the registrar. The DS record reached `.org` 10 minutes after it was saved at Porkbun, and 1.1.1.1, 8.8.8.8 and Quad9 then validated the zone. Stalwart logged the browser's public address for a webmail login through `posthold serve` (`remoteIp` on the https listener), so the PROXY v2 header works. The website certificate failed: Stalwart’s CAA record allowed only its own ACME account. v0.0.7 moved CAA to Posthold (DNS with Knot, below). The first order after the new record still failed, because Let’s Encrypt had cached the old record from an order a minute earlier (TTL 300 seconds); the next order, after the TTL, was issued. `apply` orders right after it changes CAA, so this repeats only when another order ran in the previous five minutes, and the hourly retry recovers.

`apply` now keeps `postmaster@` each domain as a mailing list forwarding to `admin_email`. Stalwart 1.3.0 does not rewrite the envelope sender, so forwarded mail fails SPF at the admin’s mailbox and arrives only if its sender signed it with DKIM; Gmail’s and Microsoft’s reports are signed. Spam sent to `postmaster@` is forwarded from the server’s IP. A local postmaster mailbox avoids both, at the cost of one more mailbox to read; forwarding was chosen.

## DNS with Knot

Knot is authoritative for every hosted domain, and no one edits zone files. Posthold writes its own records through Knot's control socket, in one transaction per zone. Stalwart writes its records as RFC 2136 updates signed with its TSIG key, and Knot's ACL limits that key to the record types Stalwart owns. In the prototype, the ACL refused an A record from Stalwart's key (NOTAUTH) and accepted TXT.

**One zone per registered domain.** A hosted domain inside another hosted domain, such as `box.example.org` beside `example.org`, gets no zone of its own: its records go into the parent's zone (`Config::zones`, `Config::zone_of`). A subdomain has no registrar, so a separate zone would be reached only through NS and DS records in the parent, and resolvers would otherwise read the parent's records for it and never see its MX, SPF or DKIM. Mail-in-a-Box does the same, and its box name is usually such a domain. Stalwart's domain for the subdomain gets `origin` set to the parent, so its RFC 2136 updates go there. Delegation, DS and SOA checks, DNS-01 records and backups all use the zone.

| Writer | Channel | Record types | Records |
| --- | --- | --- | --- |
| Posthold | Control socket | SOA, NS, A, AAAA, CAA, TXT | Zone apex, `www`, `ns1`, `ns2`, the server hostname, the panel (A, and AAAA with `ipv6`); CAA; `_acme-challenge` TXT while a website certificate is ordered |
| Posthold, from `[[record]]` | Control socket, one value at a time | A, AAAA, CNAME, TXT, MX, SRV | The operator's custom records; see below |
| Stalwart | RFC 2136, TSIG key `stalwart` | MX, TXT, CNAME, SRV, TLSA | MX, SPF, DKIM (RSA and Ed25519), DMARC, TLS-RPT, MTA-STS, `autoconfig`, `autodiscover`, client-setup TXT, SRV, TLSA |
| Knot | Itself | DNSKEY, RRSIG, NSEC3, CDS, CDNSKEY | DNSSEC |

Posthold owns each zone’s CAA record: `iodef` to `postmaster@`, and one `issue` per ACME account that orders certificates in the zone, pinned by `accounturi`. Stalwart’s account comes from its registry; Posthold registers its own before it writes the record. Until every account is registered the record holds `iodef` only, so no first order is refused. When Stalwart wrote CAA, it pinned only its own account, and Let’s Encrypt refused every website certificate.

Each domain is a Stalwart `Domain` with `dnsManagement: Automatic`, `publishRecords` set to every record type Stalwart offers except CAA, and `dnsServerId` pointing at a single `DnsServer::Tsig` (Knot on `127.0.0.1:53`, `hmac-sha256`). Stalwart then publishes the records, keeps them in sync with its config, and rotates DKIM keys once each new key is visible in DNS.

The Knot settings Posthold renders, simplified:

```yaml
key:
  - id: stalwart
    algorithm: hmac-sha256
acl:
  - id: stalwart
    address: 127.0.0.1
    key: stalwart
    action: update
    update-type: [MX, TXT, CNAME, SRV, TLSA]
policy:
  - id: posthold
    algorithm: ecdsap256sha256
    single-type-signing: on
    ksk-lifetime: 0
    cds-cdnskey-publish: always
template:
  - id: default
    dnssec-signing: on
    dnssec-policy: posthold
    journal-content: all
    zonefile-sync: -1
    zonefile-load: none
    acl: [stalwart]
```

DNSSEC decisions:

- **One key per zone** (a combined signing key, `single-type-signing`) using algorithm 13, which every registry that supports DNSSEC accepts.
- **No scheduled key rollover** (`ksk-lifetime: 0`). Rolling a key means changing the DS record at the registrar. With no rollover, that happens once, at install.
- **CDS and CDNSKEY always published**, so registries that read them can pick up the DS record without the admin.
- **The zone lives in Knot's journal** (`journal-content: all`, `zonefile-sync: -1`). Every change arrives as an update, so a zone file would be a second copy that can drift.
- **Removing one value rewrites its RRset** (`Txn::unset_value`). Knot before 3.5.6, which includes Debian 13's 3.4.6, journals `zone-unset` of a single value with TTL 0. Once the journal holds more than `journal-max-depth` (20) changes, Knot merges them into the stored zone; the TTL-0 removal then no longer matches the record, which was added with its real TTL, and the next start of Knot serves the value again. Live answers stay right until that restart, reboot or restore. A removed CNAME that comes back beside an A record makes Knot refuse every later change to the zone (`semantic check`). Removing a whole RRset keeps the TTL, so Posthold removes the RRset and sets its other values again in the same transaction, reading them with `zone-get`, which sees the open transaction. The RRset ends as it was without that value, so other writers' values stay. Fixed upstream in Knot 3.5.6 ("zone control unset does not respect the TTL value of the removed record"); the workaround can go once Posthold runs a Knot at least that new. Found in the test bed on 18 December 2026 and reproduced with Knot alone: 10 add-and-remove cycles and a restart brought every removed value back on 3.4.6, 3.4.11 and 3.5.0 to 3.5.5, and none on 3.5.6 to 3.6.3.
- **`check` looks for removals Knot may undo**: records in the journal with TTL 0, other than Knot's own DNSSEC records (`kjournalprint`, read-only). Older Posthold releases left them; a restart may bring those records back. There is no repair yet, so it is a warning.

**Custom records.** Mail-in-a-Box's `custom.yaml` becomes `[[record]]` tables in `posthold.toml`: a typed name (labels may start with `_`, the first may be `*`), a TTL, and per-type data (`A`, `AAAA`, `CNAME`, `TXT`, `MX`, `SRV`). Config validation refuses names outside the hosted domains and the A records Posthold publishes; `apply` refuses, from Stalwart's computed zone, any (owner, type) Stalwart owns, except TXT at a name it does not own, where Stalwart keeps other values beside its SPF (`crates/services/src/task_manager/tasks/dns.rs`). Because of that, Posthold never replaces an RRset for a custom record: it adds and removes single values (a removal rewrites the RRset without the value; see above), and keeps the values it added in `/var/lib/posthold/custom-records.json`, so it removes only those once they leave the config. A value is forgotten only once Knot has answered that it no longer serves it: a `zone-read` that fails (Knot down, its socket refusing) is an error, never "no records", and so is a state file that can't be read or parsed (no file means no values yet). Only Knot's `no such node in zone found` counts as empty. `check` reports such a failure as one `FAIL dns: records not checked: ...` line instead of listing records as missing.

Nameservers: `ns1` and `ns2` under the server hostname both point to the server, which meets the registrar requirement for two nameservers, as Mail-in-a-Box does. Both names are one machine, so when it is down every hosted domain stops resolving, and senders eventually bounce mail instead of queueing it. An external secondary is planned; see the next section.

### IPv6

`ipv6` in `posthold.toml` is optional, typed `PublicIpv6`: global unicast (2000::/3), not documentation, 6to4 or the IETF protocol block, so never link-local, unique local, loopback or a mapped IPv4 address. Install offers the source address of the IPv6 default route, when it is public; `none` declines. Without it, nothing changes from IPv4 only. With it:

- **AAAA records.** `apply::own_records` adds an AAAA beside every A it publishes. A `[[record]]` may not take those names' AAAA, as with A. When `ipv6` leaves the config, `apply` removes each AAAA at those names that no `[[record]]` asks for: only Posthold and `[[record]]` write addresses there. Once a `[[record]]` takes the panel's name, `apply` removes the panel's AAAA the same way, and its A only if it is `ipv4`. `check` reports each such leftover value, and each of Posthold's RRsets whose values differ from the config, not only a missing one.
- **Sending.** Stalwart's MX route goes from IPv4 only to IPv4 then IPv6, and the `default` connection strategy (the one the outbound strategy names) binds IPv6 connections to the address, through `localIps`. IPv4 stays unbound: `ipv4` may be a provider's NAT address that is not on the host. IPv4 first, because Gmail holds IPv6 senders to stricter rules (PTR, and SPF or DKIM), and IPv4 is the path already tested at each receiver. Stalwart reads both at start, so a change restarts it.
- **SPF.** Unchanged: Stalwart publishes `v=spf1 mx -all` at each domain and `v=spf1 a -all` at the hostname, and `mx` and `a` match AAAA records too.
- **Knot and the firewall.** Knot already listens on `::` when the kernel has IPv6, and Stalwart's listeners bind `[::]`. The nftables table is `inet`, so its rules cover both families, and it accepts ICMPv6, which neighbour discovery needs.
- **Glue.** `install` and `restore` print IPv6 glue for `ns1` and `ns2` beside the IPv4 glue. When `apply` changes or removes `ns1`'s AAAA in an existing zone, it prints what to set or remove at the registrar. `restore` never offers the backed-up server's IPv6 address as the default, only the one detected on the new host. A restored `[[record]]` AAAA at one of Posthold's names refuses IPv6, and restore asks again.
- **`check`.** Each AAAA is served, the address is on this host (a socket binds to it), its PTR is the hostname, and Stalwart's route and source address match. Gmail refuses IPv6 mail from an address without a matching PTR, so a wrong one fails; only the hosting provider can set it.

In the test bed, the public network is dual-stack (`2a0e:89::/64`) and fakenet holds PTR records for the servers' IPv6 addresses. Mail out over IPv6 is not tested there: mail to other domains stays queued in the bed.

### Secondary nameserver (planned)

One machine serving every zone is the largest single point of failure left. While it is down, resolvers fail for every hosted domain once their caches expire: websites, autoconfig and MTA-STS stop, and mail senders queue only for as long as their retry limit, often 4 to 5 days. A secondary keeps the zones answering through an outage, a reinstall or a restore onto a new address.

The plan:

1. **Config.** `posthold.toml` gains a list of secondaries, each a typed nameserver name (`Fqdn`) and the IPv4 address it transfers from (`PublicIpv4`). An empty list is today's behavior.
2. **Knot.** For each secondary, `apply` generates a TSIG key (kept under `/etc/posthold`, root only, and in the backups), and Knot gets a remote and an ACL: NOTIFY on every change, and AXFR/IXFR allowed only with that key. The zones stay signed on this server; the secondary serves the signed zone as it receives it and needs no DNSSEC keys.
3. **NS records.** The apex NS set gains each secondary's name. `install` and `check` print the nameserver list for the registrar with the secondary in it. Open question: keep `ns2.<hostname>` beside it, or replace it, so the registrar lists one name per machine.
4. **`check`.** The planned Secondaries row: each secondary answers with the same SOA serial as Knot, its answers carry RRSIGs, and the parent's NS set includes it.
5. **Restore.** A restore onto a new address keeps the TSIG keys, but the secondary must be told the new primary address; `restore` prints that step next to the new glue.

What it needs from the operator: a secondary that accepts TSIG-authenticated transfers and DNSSEC-signed zones. That is a free or paid secondary DNS service, or a small second server running Knot. A later `posthold install --secondary` could set up the second server, as `install` sets up the first.

The test bed can test it before choosing a provider: a third container running Knot as the secondary, with fakenet delegating `example.test` to both. It checks the transfer after NOTIFY, matching serials, signed answers from the secondary, and that the zone still resolves with the primary stopped.

## Mail with Stalwart

Stalwart does all mail, calendar, contacts and spam work, configured by Posthold through its registry. People and mail settings are managed in Stalwart's own WebUI. The fixed choices:

| Area | The one way | Why |
| --- | --- | --- |
| Storage | RocksDB on local disk | Stalwart's built-in backup covers it |
| TLS certificates | Stalwart ACME, DNS-01 through Knot | Port 443 stays with the website daemon; no port 80 challenge |
| Mail submission | Port 465, implicit TLS | One port; RFC 8314 prefers implicit TLS |
| Mail access | IMAP on 993; JMAP, CalDAV, CardDAV, ActiveSync on 443 | POP3 and ManageSieve are off; JMAP covers Sieve |
| DKIM | Automatic keys, rotated by Stalwart through Knot | No manual key handling |
| Client setup | Autoconfig, Autodiscover and SRV records, published by Stalwart | Clients configure themselves from an email address |
| Spam | Stalwart's built-in filter at defaults; the AI classifier stays off | No mail leaves the server for scoring |
| Login security | Stalwart TOTP and passkeys | Built in |
| Users, aliases, lists, quotas | Stalwart WebUI | Posthold does not duplicate them |
| Webmail | Bulwark Lite, served by Stalwart over JMAP | No separate web server or PHP stack |

The split of ownership is strict. Posthold owns the hostname, domains, DNS, certificates, listeners, backups and firewall. Stalwart's WebUI owns accounts and their mail settings. `posthold check` reports any change made in the WebUI to something Posthold owns, and the next `posthold apply` reverts it.

A fresh Stalwart opens seven listeners: 25, 465, 993, 443, plus POP3 on 995, ManageSieve on 4190 and plain HTTP on 8080 on all interfaces. `posthold apply` removes POP3 and ManageSieve and moves HTTP to `127.0.0.1:8080`, then restarts Stalwart. In the prototype, a second `apply` made no changes.

Stalwart builds SRV records and autoconfig from the `services` list in `x:SystemSettings`, not from its listeners, and that list includes POP3 and ManageSieve by default. `apply` removes both and restarts Stalwart, which reads the list at start. Stalwart rewrites the RRsets it generates but never deletes one it stopped generating, so `apply` then deletes SRV records in Knot that Stalwart no longer intends. `check` reports both.

`check` also compares the rest of what `apply` sets in Stalwart's registry: the listeners (`listener_drift`), the MX routes' address families (`outbound`, compared by `routes_off` in `check_outbound`), the webmail `Application` (`is_webmail`, `webmail_current`) and `DataRetention.backupTarget` (`own_backup`). Each comparison is the function `apply` decides with, so the two cannot disagree. `apply` does not create listeners, so a deleted one is reported without the `apply` fix. While `posthold-backup.service` runs, the backup target pointing at Posthold's staging is a `wait`, not a failure.

## Checks, backups and security

### Status checks

`posthold check` runs on demand. It prints one line per check, `ok`, `FAIL`, `warn`, `wait` or `info`, followed by the component and, for a failure, the fix; it exits non-zero when any check fails.

`posthold report` runs it every night at 04:30, after the backup window, from `posthold-report.timer`. It mails `admin_email` when the problems (`FAIL`, `warn` and `error:` lines) differ from the last report it mailed, numbers ignored, and lists only those lines; it mails once more with an all-clear when they are gone; unchanged days send nothing, as with Mail-in-a-Box's status mail. The mail goes through Stalwart over JMAP as Posthold's administrator, from that account's address, so it is DKIM-signed and kept in its Sent mailbox. The state is written only after Stalwart accepts the mail, so a failed send is retried the next night. Planned: the same results in the panel.

| Check | Fails when | State |
| --- | --- | --- |
| Types | Stalwart sends a property the pinned `registry` crate does not know | Built |
| Published records | Knot does not serve an RRset Stalwart intends, or one of Posthold's own records | Built |
| Knot | Knot does not answer SOA over UDP and TCP on port 53 for each zone | Built |
| Knot's journal | `warn` when the journal holds removals a restart may undo (TTL-0 records from older releases) | Built |
| DNSSEC | A zone has no CDS record; otherwise `check` prints the DS record for the registrar | Built |
| CAA | A zone’s CAA record differs from the ACME accounts Posthold pins | Built |
| Drift | Stalwart's registry differs from `posthold.toml`: postmaster forwarding, advertised services, stale SRV records | Built |
| DKIM keys | A domain has no active or pending key; a pending key prints a wait line, not a failure | Built |
| Hostname | The system hostname or `/etc/hosts` differs from `hostname` in `posthold.toml` | Built |
| Stalwart's certificate | The certificate Stalwart presents for the hostname on IMAP is not trusted by the system's roots, or has less than a sixth of its lifetime left; it waits while the domain is not yet delegated, and names a missing ACME provider, which `apply` registers | Built |
| Websites | `posthold serve` or the renewal timer is not running, the hostname does not reach Stalwart through port 443, a site does not answer, or port 80 does not redirect | Built |
| Certificates | A website certificate is missing once its domain is delegated, lacks a name, has less than a sixth of its lifetime left, or is not the one served | Built |
| Backups | The newest snapshot in either repository is more than 26 hours old, or the bucket lacks its lock or lifecycle rule | Built |
| Firewall | The nftables ruleset is not loaded | Built |
| Reverse DNS | The PTR record for `ipv4` is missing or does not name the hostname. Install's preflight and `check` ask the same function (`install::reverse_dns_of`); a failed lookup is `info` | Built |
| IPv6 | With `ipv6` set: the address is on no interface of this host, or its PTR record is not the hostname; without it, a lookup error is a warning | Built |
| Outbound route | Stalwart's MX route or source address differs from `posthold.toml`: IPv4 only, or IPv4 then IPv6 from `ipv6` | Built |
| Outbound port 25 | Neither Gmail's nor Outlook's mail server greets the server on port 25. Install's preflight refuses; `check` fails, with the same function (`install::outbound_smtp`); a failed MX lookup is `info` | Built |
| Blocklists | `warn` when the server's IPv4 address is on Spamhaus ZEN, Barracuda or PSBL, or a domain is on Spamhaus DBL or URIBL, with where to ask for removal. Each list is asked at its own nameservers, because Spamhaus and URIBL refuse queries through shared resolvers such as a hosting provider's, and each lookup first asks for the list's always-listed test entry, so a list that does not really answer reads "could not check" (`info`), never "not listed". SpamCop, Mailspike and SURBL are left out: their test entries do not answer this way | Built |
| Delegation | The parent zone's NS records are not exactly `ns1` and `ns2` under the hostname, or, when those names are inside the zone, its glue is not `ipv4`. Asked without recursion at the parent's own servers (the nearest ancestor with NS records), since a resolver answers from the child's NS set | Built |
| DS record | The parent's DS records do not include Knot's CDS key (`FAIL`: validating resolvers reject the zone), or it has none (`warn`: DNSSEC is off). A DS for the same key tag and algorithm with another digest type counts as a match, since a registrar may hash the key itself. Asked only once the zone is delegated here | Built |
| Secondaries | A configured secondary serves an older SOA serial | Planned, with secondaries |
| Disk | `/var/lib` (mail, zones) or the local backup copy's volume is more than 85% full (`warn`) or 95% (`FAIL`), counted as `df` does. Read with `statvfs`, each volume once. The disk, reverse DNS, port 25, delegation and DS checks run even when Stalwart does not answer and the rest of `check` stops, since a full disk is a common reason it stops | Built |

### Backups

`posthold backup` makes one encrypted snapshot of all three parts every night and stores it in two repositories: `/var/backups/posthold` on the server, on by default, and one S3-compatible bucket once `posthold backup setup` has run. A systemd timer runs it at 03:30, plus up to 30 minutes at random. The snapshot has one key, one retention policy and one id that names a consistent set. Each program writes its part to a local staging directory, and Posthold stores the directory with `rustic_core`, a Rust library for the restic repository format, then deletes it. Each repository keeps 7 daily, 4 weekly and 12 monthly snapshots, then prunes unused data. The local copy covers lost or damaged data; only the bucket covers a lost server.

Posthold reaches the bucket through its own rustic backend on OpenDAL, with only the S3 service compiled in. rustic’s ready-made OpenDAL backend compiles in about 25 storage services; dropping them took the binary from 41.7 MB to 26.2 MB. Only the keys in `backup.toml` are used, never AWS environment variables, profiles or instance metadata.

Mail-in-a-Box keeps one target at a time: local by default, or S3, rsync or B2 instead, with backups older than 3 days removed. Posthold keeps both copies, because each covers a failure the other does not, and the only cost is disk space. `[backup]` in `posthold.toml` is typed as `Backup { local: bool, s3: Option<BackupTarget> }`. `local` defaults to true; `local = false` stops the copy on the server, for small disks. With neither copy, backups are off and `check` warns, as Mail-in-a-Box does when its target is off.

| Part | How it is written | Prototype result |
| --- | --- | --- |
| Stalwart | Built-in backup to a `FileSystem` target, started as a `StoreMaintenance` task of type `backup` | 19 MB in 208 ms for 1,200 messages |
| Knot | `knotc zone-backup +journal`: records, signing keys, timers | Without `+journal`, the backup has keys and timers but no records, because there is no zone file |
| Posthold | `posthold.toml`, the TSIG key, Stalwart’s admin credentials, its config.json, and the websites in `/var/lib/posthold/www`. Website certificates are not kept; a restored server orders new ones | Copied by Posthold |

Stalwart's own S3 target and encryption are not used. That target is write-only, so a restore needs a download first anyway, and it would leave Knot and Posthold on a second path with a second key and a second retention schedule. Stalwart's compression is also off, so that the restic format can deduplicate between nights.

Install creates the repository password, prints it once, to be stored off the server, and takes the first local backup. `posthold backup setup` then asks for the endpoint, region, bucket and access key. The password and keys stay in `/etc/posthold/backup.toml` (root only). The bucket is a typed `BackupTarget` in `posthold.toml`: an `https://` endpoint, or `http://` only to a private address. Stalwart’s backup target is set only while `posthold backup` runs; `apply` turns it off otherwise, so Stalwart’s own scheduled backup writes nothing.

The bucket must have S3 object lock, so a stolen key cannot delete the backups. Most providers only offer it when the bucket is created; setup refuses a bucket without it. Setup makes new objects locked for 30 days in governance mode, unless the bucket already locks for 30 days or more, and sets a lifecycle rule that deletes data a day after it is unused and unlocked. The rule leaves out delete-marker cleanup (`ExpiredObjectDeleteMarker`): Backblaze B2 accepts it only paired with an expiration by days, which would hide current data, and removes orphan markers itself. On other providers the markers stay; they hold no data. A lock counts from upload, so each backup extends the lock of every object still in use once fewer than 7 days are left; otherwise mail older than a month would sit unlocked. rustic needs no lock files and its backups never delete, so it works under object lock; pruning only adds delete markers. Uploads carry Content-MD5, which object lock requires. Governance mode was chosen over compliance so that locked data can be deleted early, at the cost that a key allowed to bypass governance can delete it too.

`posthold restore` on a fresh server asks where the backup is: the bucket, or a directory holding a copy of `/var/backups/posthold`. It installs the pinned versions and reads the newest snapshot. It runs `knotc zone-restore +journal`, then `stalwart --restore-backup`, then `apply`, a first backup and `check`. It asks for the new server’s IPv4 and IPv6 and, when either changed, prints the new glue records. The restored database also holds the backup task that made the snapshot; restore removes it. After an attack on the bucket, the repository as it was before is copied out of the locked versions (for example `rclone copy --s3-version-at`) and restored from that directory. In container tests, restores onto new addresses from the locked bucket and from a copied local repository each brought back every message (3 users, 8 mailboxes each), the same DKIM keys and the same DNSSEC keys, so the DS records stay valid.

### Security

The nftables ruleset is generated from a typed `Ruleset` and allows inbound traffic only on these ports:

| Port | Service |
| --- | --- |
| 22/tcp | SSH |
| 25/tcp | SMTP |
| 53/tcp, 53/udp | Knot |
| 80/tcp | `posthold serve`: redirect to https |
| 443/tcp | `posthold serve`: websites; Stalwart’s names passed through (HTTPS, JMAP, DAV, ActiveSync, WebUI, webmail) |
| 465/tcp | Mail submission |
| 993/tcp | IMAP |

Knot accepts updates only from `127.0.0.1` with a valid TSIG key. Stalwart bans abusive IP addresses itself, so Posthold adds no fail2ban. Unattended upgrades install Debian security patches daily.

## Panel and websites

A `posthold serve` daemon owns ports 443 and 80. It reads the hostname a client asks for (TLS SNI) without decrypting. Mail hostnames pass through to Stalwart still encrypted; the daemon serves the panel and websites itself. A connection is routed once, by its SNI, but browsers reuse an HTTP/2 connection for every name its certificate covers; so each request's host (`:authority` or `Host`) must be the connection's name, or the answer is 421 Misdirected Request and the browser opens a connection for that name. Routing, websites and their certificates shipped in v0.0.5; the panel is not built yet.

*Port 443 routing: 1 daemon, 3 destinations*

```
                      ┌─ mail hostname, autoconfig, autodiscover, ─▶ Stalwart 127.0.0.1:8443
 port 443 ──SNI──▶    │  mta-sts, no SNI                              (still encrypted, PROXY v2)
 posthold serve ──────┼─ admin.<primary domain> ─────────────────▶ Posthold panel
                      └─ <domain>, www.<domain> ─────────────────▶ static site (www redirects)
 port 80 ────────────────────────────────────────────────────────▶ redirect to https
```

Only the daemon is new. Stalwart keeps its listeners and certificates; its https listener moves to loopback.

| Hostname | Served by | Certificate |
| --- | --- | --- |
| The server hostname (`mail.example.org`) | Stalwart, passed through: webmail, JMAP, `/admin`, `/account` | Stalwart’s, DNS-01 through Knot |
| Every other name Stalwart publishes (autoconfig, autodiscover, mta-sts) | Stalwart, passed through | Stalwart’s |
| No SNI | Stalwart, passed through, so mail clients behave as today | Stalwart’s |
| `admin.<primary domain>` | The daemon: Posthold panel, and redirects to Stalwart’s web apps | The daemon’s, DNS-01 through Knot |
| `<domain>` and `www.<domain>` for each mail domain | The daemon: static site; www redirects to the bare domain | The daemon’s: Let’s Encrypt, one per domain for it and www, DNS-01 through Knot; self-signed until issued |

`apply` generates this table from `posthold.toml`. Port 80 only redirects to https; the firewall opens it.

### Why this shape

- **Stalwart can share 443.** With a `DnsServer` configured, Stalwart’s bootstrap picks DNS-01 for ACME instead of TLS-ALPN-01 (`crates/jmap/src/registry/mapping/bootstrap.rs`). Posthold configures Knot as that server, so Stalwart’s certificates never need port 443. Bootstrap creates the provider only when its account registration succeeds; when it fails, `apply` creates one (DNS-01, the same directory as Posthold’s), writes the CAA pin for it, and then points the hostname’s domain at it, which makes Stalwart order at once.
- **Passthrough, not a terminating proxy.** Stalwart keeps its certificates, listeners and HTTP stack. A terminating proxy makes Stalwart log the proxy’s IP and can trigger `http.x-forwarded-invalid`.
- **Client IPs survive.** Stalwart’s https listener moves to `127.0.0.1:8443` and trusts PROXY protocol v2 from `127.0.0.1`. The daemon sends that header before the passed-through bytes.
- **Our daemon, not HAProxy or nginx.** Debian 13’s HAProxy 3.0.11 and nginx 1.26.3 can route by SNI. But the panel needs a daemon anyway: one new service instead of two. Reconsidered on 18 December 2026: see "nginx on ports 443 and 80 (proposed)".
- **Not Stalwart alone.** Stalwart serves bundled apps by a single path segment (`/admin`, `/webmail`) only. It has no per-hostname sites and no reverse proxy (`crates/common/src/manager/application.rs`).
- **The panel gets its own hostname, for now.** Putting it under a path on the mail hostname, as Mail-in-a-Box does with `/admin`, means decrypting and proxying all of Stalwart’s web traffic. See "Where the panel lives" below for the options and the plan.

### Where the panel lives

Decided on 17 December 2026. TLS hides the path, so without decrypting, `serve` can route by hostname (SNI) only.

| Option | Admin's URLs | Verdict |
| --- | --- | --- |
| A. Its own hostname, routed by SNI | `admin.example.org`, `mail.example.org/webmail` | Chosen first. Simple; `serve` sees no mail traffic |
| A, plus redirects | `admin.example.org/webmail`, `/users`, `/account` redirect to Stalwart’s apps | Part of A: one name to remember, at no cost, since `serve` already decrypts the panel’s hostname. The address bar ends on `mail.example.org` |
| B. One hostname: `serve` decrypts the mail hostname and proxies to Stalwart | `mail.example.org/posthold`, `/webmail`, `/admin`, as in Mail-in-a-Box | Planned as a separate step after the panel ships, built on a proven proxy, not on our own |
| C. The panel as a Stalwart app, like webmail | `mail.example.org/posthold` | Not viable: Stalwart serves only static files for apps, so it needs a JavaScript build and a backend on another hostname anyway |
| D. A path on the mail hostname without decrypting | n/a | Impossible: the path is encrypted |

**Single sign-on is not available either way.** Stalwart’s HTTP code sets no cookies, so it keeps no browser session: webmail, `/admin`, `/account` and the panel each ask for the password. They share the same credentials, so a password manager fills them.

**Mail-in-a-Box decrypts all of its web traffic.** nginx owns port 443 for the box’s hostname and serves `/admin` (its Python panel on localhost), `/mail` (Roundcube), `/cloud` (Nextcloud, also CalDAV and CardDAV) and ActiveSync. IMAP and SMTP never pass through nginx. Decrypting at the front proxy is the usual design, not a risk in itself. What makes B costly here:

1. **Who decrypts.** B needs a full reverse proxy: HTTP/2, WebSockets, EventSource, WebDAV methods and large uploads.
2. **Stalwart is its own HTTPS server.** B decrypts and re-encrypts on the same machine. Today’s passthrough runs Stalwart as its authors do.
3. **Blast radius.** A proxy bug in B breaks webmail, calendar sync and JMAP clients; in A it breaks only the panel and the websites.

**B, done with a proxy we reuse.** Candidates:

| Proxy | Fit |
| --- | --- |
| hyper, already in the tree (1.13) | Best fit: the HTTP library under axum handles HTTP/2, streaming and upgrades; Posthold writes only the forwarding. No new dependency, same runtime as `serve` |
| Pingora (Cloudflare) | Built for this and proven at scale, but it brings its own server model beside axum and is heavy; its rustls support is newer than its OpenSSL backend |
| nginx or Caddy as a second service | Mail-in-a-Box’s approach and robust, but a second daemon whose configuration Posthold generates |

With hyper: `serve` decrypts only the mail hostname on 443, with its own Let’s Encrypt certificate by DNS-01 (Stalwart keeps its own for IMAP and SMTP); it forwards to Stalwart’s loopback listener with the PROXY header, so Stalwart still logs real client addresses without `X-Forwarded-For`; `/posthold` is the panel. The bed tests webmail, JMAP push, CalDAV and uploads through it before it ships.

**Stalwart as a library, in one binary: not now.** It is within reach: Stalwart’s `main.rs` is 175 lines, Posthold already pins its crates, and Posthold’s AGPL-3.0-only license allows linking, built without Stalwart’s `enterprise` feature (licensed differently). The costs:

- The binary grows from 26 MB to about 170 MB (Stalwart’s own size), and release builds include RocksDB’s C++ build.
- Posthold would depend on Stalwart’s internal crate APIs, which change between releases; the JMAP registry is meant for outside clients.
- One process: a panel bug can stop mail, and `serve`’s sandbox goes away.
- Every Stalwart security fix needs a Posthold release, and operators cannot follow Stalwart’s upgrade notes.
- It does not solve routing: Stalwart’s HTTP server has no hook for outside routes, so serving the panel inside it means maintaining a fork.

**Plan.** 1. The panel, at `admin.<primary domain>` with the redirects; its code does not depend on where it is served. 2. B with hyper, as its own change, tested in the bed and dropped if it proves fragile.

### Panel

The panel covers only what Stalwart’s WebUI lacks: status checks, custom DNS records, websites, adding a domain, and backups. Users, aliases, quotas and two-factor sign-in stay in Stalwart’s `/admin`, and the panel links there.

Admins sign in through Stalwart, which is an OAuth/OpenID Connect provider; the panel is its OAuth client. Posthold stores no passwords, and Stalwart’s two-factor sign-in covers the panel.

The panel edits `posthold.toml` and runs `apply`, with the same parsing and checks as the CLI. Editing by hand and editing in the panel change the same file. The binary renders the pages as HTML, so a release stays one static file with no Node or Python build.

**Built so far: sign-in, the status page, and the DNS records, Websites and Backups pages;** see DNS, Websites and Backups pages below.

- **Sign-in.** `apply` registers the panel in Stalwart's registry as OAuth client `posthold-panel`: a public client (PKCE, no secret), redirect `https://admin.<primary domain>/signin/done`, scopes `full`, grant type authorization code. Stalwart's own login page asks for the password, the second factor and, the first time, consent. The panel redeems the code at Stalwart's loopback listener, then asks for `x:SystemSettings/get` with the user's token. Only administrators may read it, and only with the `full` scope, which Stalwart grants only to registered clients. Then the panel drops the token without revoking it. The token never leaves the server and expires within the hour (Stalwart's default), and revoking it would delete Stalwart's record of the user's consent, so Stalwart would ask for it at every sign-in. Consent is remembered for 30 days after the last sign-in, as for Stalwart's own web interface. Refused sign-ins are logged with the reason. Stalwart's userinfo carries no role, so this call is the admin check.
- **Name.** The panel is `admin.<primary domain>` unless that name is the server hostname or a `[[record]]` uses it; then there is no panel, `check` says so, and `apply` withdraws the panel's A record and its sign-in.
- **Sessions.** A cookie signed with HMAC-SHA256, holding the username and an expiry 12 hours on: `HttpOnly`, `Secure`, `SameSite=Lax` (Lax, so it survives the return from Stalwart when the mail hostname is on another site). The key is `/var/lib/posthold/panel/session.key`, made by `apply`, not backed up; a new key signs everyone out. Form posts carry a CSRF token (an HMAC of the session cookie), and a browser `Origin` must be the panel's or `null`. Pages forbid framing, caching and any outside resource. The referrer policy is `same-origin`: with `no-referrer`, browsers send `Origin: null` on every form post. Sign-out ends the cookie in that browser only; a copied cookie stays valid until it expires (server-side sessions are a later step).
- **Queue.** `serve` runs as the unprivileged `posthold-web` user, so it writes requests (`{"action":"check"}`) into `/var/lib/posthold/panel/queue`, its only writable path and the only one it owns. `posthold-queue.path` starts `posthold queue` as root whenever a request waits. It takes only plain files, never a link or a pipe that `serve` could have put there. It first takes every request (renamed `.taken`, which the path unit ignores), then loads `posthold.toml`, runs them, saves the result and removes them. Nothing that can fail comes before the taking, so a broken `posthold.toml` shows as the check's error on the status page instead of a request that restarts the service until systemd stops it. Several clicks are one check. `check` fails when the path unit is not active, and `apply` resets and starts it.
- **Status.** `check` builds a typed `findings::Report`. The CLI prints it, the nightly report mails its problems, and both the nightly report and the queue save it to `/var/lib/posthold/panel/check.json`. The status page shows problems first, then waiting items, then every check, with "Run check now"; see Status page below.
- **Redirects.** `/webmail`, `/users` and `/account` go to Stalwart's webmail, `/admin` and `/account` on the mail hostname.
- **Checks.** `check` reports the client registration, the cookie key, the queue's path unit, and that `https://admin.<primary domain>/` answers 303 (to the sign-in).

#### Status page

Redesigned on 17 December 2026; mockup in the Posthold panel design canvas. The old page showed each finding as `level component: message`, the way `check` prints it. The redesign keeps the same report and the same order (problems, then waiting, then the rest) and changes what the admin reads.

*The page, top to bottom*

```
 ┌─ trencadís band ────────────────────────────────────────────────────┐
 │ [mark] posthold                Webmail ↗  Users ↗ │ admin@…  Sign out │
 ├─────────────────────────────────────────────────────────────────────┤
 │ (pigeon) One thing needs you                       [Run check now]  │
 │          Checked 3 hours ago, by the nightly check.                 │
 │ Needs you              FAIL  title · detail · raw line  [fix]       │
 │ Waiting, nothing to do WAIT  title · detail · raw line              │
 │ For your registrar     posthold.org  23131 13 2 …                   │
 │ 22 checks pass                                        [Show all]    │
 │ In Stalwart            Webmail · Users and aliases · Your account   │
 └─────────────────────────────────────────────────────────────────────┘
```

- **Headline.** One sentence from the counts: "One thing needs you", "Everything checks out", or "Checking your server…" while a check runs. The pigeon mascot shows the same state: worried, happy or waiting. The line below says when the check ran and whether the nightly timer or a person started it.
- **Problems in plain words.** Each `FAIL` and `warn` shows a title ("The off-site copy is 61 hours old"), one sentence on why it matters, the raw `check` line in small type for searching and support, and a fix: a command to run as root, or a link such as a blocklist's removal form. A finding without help shows its raw line as the title.
- **Waiting.** `wait` findings get their own heading, "Waiting, nothing to do", so a new domain's pending certificate or DKIM key does not read as an alarm.
- **For your registrar.** Each domain's DS record in its own box, selectable in one click, instead of an `info` line among the checks.
- **Passing checks.** One count, "22 checks pass", and a "Show all" that lists them by area (DNS, Mail, Websites, Backups, Panel, Reputation, System). A `<details>` element, so it needs no script.
- **In Stalwart.** Webmail, users and aliases, and the admin's own account, as today's Apps.
- **Header.** No server name: the admin already typed the panel's address. No tabs until a second page exists.

**Typing.** The wording lives in the checks, not in a table that matches messages in the panel, so a reworded message cannot lose its help. `findings::Finding` gains `help: Option<Help>`, with `Help { title, detail, fix: Option<Fix> }` and `Fix::Run { command }` or `Fix::Open { url }`. `Report::push` and `check` return the finding just added, so a check writes `r.check(ok, "backup", line).help(title, detail).fix(Fix::run("journalctl -u posthold-backup"))`; help on a passing check is dropped. `Report` gains `registrar: Vec<Ds>`, filled by `Report::ds`, which also pushes today's `info` line, so the CLI and the nightly mail print what they print now. `panel::Status` gains `by`, the nightly report or the panel, for the line under the headline. All three new fields default when missing, so a `check.json` saved by an older version still loads. The nightly mail can use the titles later; this change leaves it as it is.

**Fonts.** Fraunces (headings), Alegreya Sans (text) and Gwendolyn (the wordmark), Latin subsets in WOFF2, about 175 KB, compiled into the binary and served by the panel under `/assets/fonts/`. Nothing loads from elsewhere. Assets are the only responses that may be cached, for a week; the stylesheet's URL carries the version, so an upgrade fetches it anew. All three are under the SIL Open Font License 1.1; their license files ship in the repository beside them. Code and raw lines use the system's monospace font.

**Dark mode.** The panel follows the system setting today and keeps doing so, with a dark palette of the same colours: warm near-black ground, sand text, a lighter Mediterranean blue, and the same red, amber and green chips at contrast that passes 4.5:1.

**Stylesheet.** One file, `assets/panel.css`, compiled into the binary and served at `/assets/panel.css`. Its rules sit in cascade layers (`reset, base, components, pages, utilities`), so a later layer wins without specificity contests; colours, spacing and fonts are custom properties, swapped for dark mode. Templates carry classes only, no `style` attributes or `<style>` blocks, so the content security policy is `default-src 'none'; style-src 'self'; font-src 'self'`, with no `'unsafe-inline'`. A test fails if a rendered page contains `style=`.

**No script.** Pages stay plain HTML and CSS. "Run check now" stays a form post; while it runs, the page refreshes itself every 3 seconds, as now.

**Motion.** CSS only, small and quick: 150 to 250 ms, moving only `opacity` and `transform`, and all of it inside `@media (prefers-reduced-motion: no-preference)`, so people who turn motion off get none. Where a browser lacks a feature, the page works the same without the motion.

| Where | What moves | How |
| --- | --- | --- |
| Between pages and after "Run check now" | The old page fades into the new one; the headline and pigeon stay in place | Cross-document view transitions: `@view-transition { navigation: auto; }`, with `view-transition-name` on the headline and pigeon. Chromium and Safari support them; elsewhere the page swaps as today |
| While a check runs | The pigeon's three waiting dots pulse one after another; the button shows "Checking…" | `@keyframes` on the dots' opacity |
| Show all | The list of passing checks slides open | `interpolate-size: allow-keywords` and a transition on `::details-content`; browsers without them open it at once |
| Buttons, links, cards | Border and background ease on hover and keyboard focus; a press sinks by 1 px | `transition` on colour and `transform` |
| A finished check | The headline's pigeon changes mood with a short fade | Part of the view transition |

No entrance animation on the findings: the page reloads every 3 seconds while a check runs, and rows sliding in each time would distract. To be checked in the bed: whether the timed refresh counts as a reload, which view transitions skip, and if so whether a refresh to `/` by URL keeps the fade.

**Tests.** Unit tests: help is dropped on passing checks, an old `check.json` loads, the page renders problems, waiting items, DS records and the grouped passing checks from a sample report, and only the known assets are served. The bed run on 17 December 2026 rendered the page in Chromium for a fresh install, a clean run, a pending certificate and DKIM keys, and an unreachable bucket, in light and dark. It found one problem: an unreachable bucket showed three failures (the copy, its lock, its lifecycle) and its error twice. Now `check` asks the bucket first and stops there when it fails, with one problem in plain words by the kind of failure (`s3::S3Error`): it doesn't answer, it refuses the key, it is gone, it is in another region, or another error. The raw error stays in the small line.

#### DNS, Websites and Backups pages (planned)

Planned on 17 December 2026; mockups in the Posthold panel design canvas. Four pull requests, each run in the test bed before merging: the groundwork, then one page each.

```
browser ──form──▶ serve ──parse──▶ queue/<id>.json ──path unit──▶ posthold queue (root)
   ▲   (posthold-web)                                               │ parse again
   │                                                                ├─ edit posthold.toml
   └──── page reads ◀── results.json, check.json ◀─ save ───────────┴─ apply / renew / backup
```

**1. Groundwork.**

- **Typed requests.** `panel::Request` grows from `Check` to `AddRecord(DnsRecord)`, `RemoveRecord(DnsRecord)`, `Renew`, `Backup`, `SetLocalBackup(bool)` and, later, `AddDomain(Fqdn)`. `serve` parses form input into these types and refuses what does not parse. Root parses the file again and trusts nothing in it. Adding a record refuses the panel's own name: `apply` would succeed and withdraw the panel mid-session, and only SSH could undo it. A record there stays possible by editing `posthold.toml`.
- **Changes apply at once.** Each change edits `posthold.toml` and runs `apply`, as Mail-in-a-Box does. The mockup's "1 change is not applied yet" and Discard need a draft kept beside `posthold.toml`, a second copy of the desired state, so they are dropped.
- **One writer for `posthold.toml`, keeping comments.** `Config::save` stays the only writer. It validates, then edits the file on disk with `toml_edit`, changing only the keys, array values (such as a domain added to `domains`) and `[[record]]` tables that differ, so the admin's comments survive. If the edited text does not read back as the same `Config`, or the file is missing or broken, it writes the whole struct fresh. Install, `backup setup`, restore and the panel all use it.
- **Results.** `posthold queue` saves each request's outcome to `/var/lib/posthold/panel/results.json`, newest first, the last 20: the request, who asked, when, and the error if any. A failed `apply` saves the previous `Config` and applies it again, so the server and `posthold.toml` stay as they were. Each page shows the latest result for its own requests.
- **Busy.** Requests run one at a time, in the order made. While one runs, every form is disabled and the page says what is running ("Adding the record…", "Backing up…") and refreshes every 3 seconds.
- **Audit.** Every request is logged to the journal with the user's name, as "Run check now" is.

**2. DNS records page.**

- **Tabs.** Status, DNS records, Websites and Backups under the header, each added with its page, so no tab links to a page that does not exist.
- **Your records:** one zone at a time (a switcher when there are several), with name, type, value, TTL and Delete. The add form builds the record through the same serde types as a `[[record]]` table, then asks `Request::refused`: the same edit and `Config::validate` that root runs, on a copy. So the panel and `apply` refuse the same things, in the form, with the admin's input kept. Priority, weight and port show only for MX and SRV, by CSS `:has()`. Stalwart's own conflicts are only known to root: those come back as the change's result. No Edit: delete, then add.
- **Latest change:** the newest add or delete in the zone, from `results.json`, done or with its error. While a request runs, the forms are disabled and the page refreshes; a form posted meanwhile, from a page opened earlier, is refused with the reason, not dropped.
- **Managed for you:** the records Posthold and Stalwart keep, read only, with who keeps each, as Knot serves them, less any value a `[[record]]` asks for (a custom TXT can share Stalwart's RRset at the apex). `serve` can't ask Stalwart or Knot, so `check` saves them per zone in `check.json` (`Report.managed`) beside the findings; the page says when they were read. An RRset Knot does not serve yet shows as such.

**3. Websites page.**

- Per domain: whether an `index.html` was uploaded or the placeholder shows, the certificate (issuer and days left, or self-signed and why), the other names it answers (`www` redirecting, the panel), the folder, and the upload command to copy. `serve` reads all of this itself: the routes, the certificates and the site folders are already in its read-only view. Why a certificate is missing (not delegated yet, or ordering failed) is the latest check's finding for the domain, since only root can tell.
- **Retry certificate now:** shown when the certificate is missing, misses a name, or is not renewing; queues `Renew`. Refused with the reason while another request runs, as on the DNS page.
- **Who answers on port 443:** the routing table from `web::routes`.
- **Add a domain:** a form under the sites, since every hosted domain has a card there. It queues `AddDomain(Fqdn)`, which appends the domain to `domains` in `posthold.toml` and runs `apply`; a failed `apply` puts both back, as for records. The form parses the name as `domains` does and asks `Request::refused` first. Refused: a name already listed; the names Posthold answers for this server (the hostname, `ns1` and `ns2` under it, the panel, a domain's `www`, Stalwart's `autoconfig`-style names); a parent of a hosted zone, which would take that zone over; and whatever `Config::validate` refuses, such as an `admin_email` at the new domain's `postmaster@`. A domain inside a listed one joins its zone (`Config::zones`), and the notice says there is nothing to change at a registrar. For a zone of its own, the card shows the nameservers (and glue, only for the hostname's own zone) from `Config::delegation`, which install prints too, while the latest check says its certificate waits for them; the DS record stays in the Status page's registrar box. Removing a domain stays in `posthold.toml`: it would delete a zone, mail routing and a site.

**4. Backups page.**

- **Each copy** (on this server, off-site) with its latest run: saved, size added and in total, snapshots kept, and the bucket's lock as the run read it; or the error. `posthold backup` records each run, typed (`backup::Run`), in `/var/lib/posthold/panel/backups.json`, the last 30, whatever the outcome; it is the run's result, like `check.json`, not a copy of the repository. **Recent runs** lists them, per copy.
- **Needs you:** the latest check's backup findings that failed or warn, the same items as on the Status page, matched by their typed component.
- **Back up now:** queues `Backup`, refused while both copies are off. A failure points to Recent runs, since the service's own error only says it failed; a run is recorded even when it stops before staging, such as for an unreadable `backup.toml`. A run that stopped before copying shows as failed on both copies' cards. **Turn the copy on this server off or on:** queues `SetLocalBackup`. Root refuses to turn it off when there is no bucket, since it is then the only copy; the page hides the button in that case. Editing `posthold.toml` still allows it.
- S3 settings and restore stay on the command line: the keys and the repository password never pass through the panel, and a restore replaces the server it runs on.

**Not in these steps.** Removing domains, editing users (Stalwart's admin does it), and sessions held on the server.

**Tests.** Unit tests for each request's parsing, for `config::edit` keeping comments and refusing invalid results, and for each page's rendering from a sample. In the bed: add and remove a record and see Knot serve it, retry a certificate against Pebble, back up now, and switch the local copy off and on, each from the panel.

### Websites

As in Mail-in-a-Box, every mail domain gets a site with no extra config. `apply` creates `/var/lib/posthold/www/<domain>/`, and the daemon serves it; `/` shows a placeholder page until an `index.html` is uploaded. Sites are static files only.

Files are uploaded over SFTP with the server’s SSH login; the panel has no file manager. Backups include `/var/lib/posthold/www`.

`apply` publishes A records for each bare domain and www. A custom A, AAAA or CNAME record on a name replaces Posthold’s record, and the daemon stops serving that name (Mail-in-a-Box’s rule in `management/web_update.py`).

The daemon answers GET and HEAD only, and never serves dotfiles such as `.git` or `.env`. Text files are sent as UTF-8: the file server names a type from the extension but no charset, and browsers would otherwise guess one. `www.<domain>` and port 80 answer with a 308 redirect; port 80 answers 404 for names the server does not host.

Website certificates come from Let’s Encrypt through DNS-01: Posthold writes the `_acme-challenge` TXT record into Knot itself, so no port 80 challenge is needed. It orders one once the domain’s nameservers include `ns1` under the hostname. `posthold-renew.timer` runs `posthold renew` hourly, which renews with a third of the lifetime left; `check` fails with a sixth left. Until a certificate exists, the daemon presents a self-signed one, so browsers warn and then show the site. Certificates live in `/var/lib/posthold/certs`, owned by root and readable by the `posthold-web` group, and are not backed up.

The daemon runs as `posthold-web`, a system user with no login and no home, with only the capability to bind ports below 1024. A fixed system user rather than systemd's `DynamicUser`: its files keep one owner that `check` can verify, and its uid does not change between runs. It sees read-only copies of `posthold.toml`, the websites and the certificates; Stalwart’s and Knot’s data are hidden from it. It may open only IPv4 and IPv6 sockets, not Unix ones, and D-Bus's and systemd's sockets (`/run/dbus`, and `private`, `userdb`, `journal` and `notify` in `/run/systemd`) are hidden as well. Not all of `/run/systemd`: systemd stages the sandbox's mounts there, and hiding it fails the start with status 226/NAMESPACE. `ProtectProc=invisible` hides other users' processes from it. It reads the certificates and the panel's files (`session.key`, `check.json`, `results.json`, `backups.json`) as a member of the `posthold-web` group: they are root's, mode 0640, in directories of mode 0750. It owns only the queue (0700). Websites must be readable by everyone, as the panel's upload command sets. `apply` creates the user and sets these modes and owners, so a server upgraded from a release that ran the daemon as root moves over on its first `apply`; install and restore run the same step. `check` fails when the unit, the user the daemon runs as, or any of those modes and owners differ. `systemctl reload posthold-serve` rereads the configuration and certificates, and keeps the old state if that fails. Its unit names the Posthold version, so an upgrade restarts it.

The unit mounts `posthold.toml` alone into a hidden `/etc/posthold`, because the folder also holds secrets. A mount keeps the file it was given: a save by Posthold or an editor writes a new file and renames it, and a reload would still read the old one. So `apply` compares the file with the one the daemon sees (through `/proc/<pid>/root`) and restarts it when they differ, and reloads it otherwise. `check` reports the same comparison.

## nginx on ports 443 and 80 (proposed)

Proposed on 18 December 2026; not built. It replaces the web side of `posthold serve` with Debian's nginx, and keeps the panel in Rust behind it.

### Why

The daemon was chosen over nginx because "the panel needs a daemon anyway: one new service instead of two" (see "Why this shape"). Since then, most of the work on the daemon has been rebuilding what nginx already does, on the code that faces the internet:

| Work on `posthold serve` | In nginx |
| --- | --- |
| Refuse symlinks that lead out of a site | `disable_symlinks on` |
| Timeouts and a cap on connections | `client_header_timeout`, `keepalive_timeout`, `limit_conn` |
| HTTP/2 reusing one connection for several names: a redirect loop, fixed by answering 421 | Picks the site by host on every request |
| A request log, rotated and compressed | `access_log`, and Debian's `/etc/logrotate.d/nginx` |
| The daemon runs as root | Workers run as `www-data`; the master only binds ports and reads keys |
| Later: HTTP/3, compression, range requests, caching headers | Built in |

Each new web feature, and each security bug in one, would stay Posthold's to build and fix. Debian's nginx gets security updates through `unattended-upgrades`, independent of Posthold releases.

### Options considered

| Option | Passthrough by SNI with PROXY | Static sites with our certificates | On Debian 13 | Outcome |
| --- | --- | --- | --- | --- |
| nginx 1.26.3 | `stream` with `ssl_preread`, `proxy_protocol on` (v1) | Yes | `nginx` and `libnginx-mod-stream`, both 1.26.3-3+deb13u12 | Chosen |
| Caddy | Only with the `caddy-l4` plugin, built in with xcaddy | Yes | 2.6.2 in main, 2.11 in backports, none with l4 | We would build and ship our own Caddy, and turn off its automatic certificates, which Posthold does itself |
| Ferron (Rust) | No: layer 4 proxying is a proposal for Ferron 3 | Yes | No | Look again when passthrough ships |
| Pingap, River (Rust, on Pingora) | Not found | Through a plugin | No | Young; Pingora is a library to build a proxy with |
| HAProxy 3.0 | Yes, PROXY v2 | No directory serving | Yes | Would still need a web server |
| Angie, freenginx | As nginx | As nginx | No (own repository, or source) | No gain over Debian's nginx |
| Keep the daemon | Yes | Yes | n/a | Works, at the cost above |

### Shape

```
                      ┌─ mail hostname, autoconfig, autodiscover, ─▶ Stalwart 127.0.0.1:8443
 port 443 ──SNI──▶    │  mta-sts, unknown names, no SNI               (still encrypted, PROXY v1)
 nginx stream ────────┤
                      └─ admin.<primary>, <domain>, www.<domain> ─▶ nginx http, on a local socket
                                                                     (still encrypted, PROXY v1)
 nginx http ──────────┬─ <domain> ──────────────────────────────▶ static site
 (TLS ends here)      ├─ www.<domain> ──────────────────────────▶ 308 to <domain>
                      └─ admin.<primary> ───────────────────────▶ Posthold panel, on a local socket
 port 80, nginx http ──────────────────────────────────────────────▶ 308 to https; 404 for unknown names
```

- **One port, two stages.** A port that `stream` listens on can't also serve HTTP, so `stream` on 443 passes Posthold's names, still encrypted, to an `http` server on a Unix socket (`listen unix:/run/nginx-posthold/https.sock ssl proxy_protocol`), the setup Stalwart's own nginx guide describes. That server ends TLS and takes the client address from the PROXY header (`set_real_ip_from unix:; real_ip_header proxy_protocol`).
- **Stalwart's side does not change.** Its https listener stays on `127.0.0.1:8443` and trusts PROXY from `127.0.0.1`. Debian's nginx sends PROXY v1 from `stream` (v2 needs nginx 1.31.4, per Stalwart's nginx guide). Stalwart 1.3.1 parses both: it reads the header with the `proxy-header` crate's default `ParseConfig` (`crates/common/src/network/listen.rs`), which allows v1 and v2.
- **The routing table stays the single source.** `web::routes(&Config)` becomes the `map $ssl_preread_server_name` in `stream` and the `server` blocks in `http`. Unknown names and no SNI go to Stalwart, as `Routes::route` does today.
- **One renderer.** `NginxConf::render` writes the whole `/etc/nginx/nginx.conf`, as `KnotConf::render` writes `knot.conf`. `apply` writes it to a temporary file, runs `nginx -t -c` on it, then moves it into place and reloads nginx. Debian's `sites-enabled`, `conf.d` and default site are not included. `check` reports when the file differs from what `apply` would write. Hand edits are not supported, as with `knot.conf`.
- **Certificates.** `acme.rs` keeps ordering them and writing `/var/lib/posthold/certs/<domain>.crt` and `.key`. nginx's master process reads them as root. After a renewal, `posthold renew` reloads nginx. Until a domain has a certificate, `apply` writes a self-signed one to the same paths, so nginx always starts.
- **Websites.** `root /var/lib/posthold/www/<domain>`, `index index.html`, `disable_symlinks on`, GET and HEAD only, dotfiles answer 404, `charset utf-8` for text types, the placeholder page until an `index.html` exists, and the security headers the daemon sends today.
- **The panel.** The Rust panel stays, as a small HTTP app on `/run/posthold/panel.sock`, run as its own user (`posthold-web`) with no capabilities and no ports. nginx proxies `admin.<primary>` to it. The queue to root is unchanged. `posthold serve` becomes `posthold panel`, and the panel's unit replaces `posthold-serve.service`.
- **Logs.** One format with the host in front of nginx's "combined", in `/var/log/nginx/access.log`, rotated and compressed by the logrotate file Debian ships with nginx. The panel's `/signin/done` carries an OAuth code in its query, so the panel's lines log the path without the query. Stalwart's passed-through traffic has no requests to log; `stream` can log one line per connection (address, name, bytes).
- **Limits.** Header and body timeouts, keep-alive timeouts and a per-address connection limit, set in `nginx.conf` with a comment for each value. Passed-through connections keep long timeouts, for IMAP IDLE over webmail and JMAP push.
- **Firewall and DNS.** Unchanged: ports 443 and 80, the same names and records.

### What goes

- `src/serve/hello.rs` (ClientHello parsing), `proxy.rs` (passthrough), `site.rs` (websites, redirects, port 80) and the TLS, certificate and connection code in `src/serve/mod.rs`: about 800 lines, the riskiest in the project.
- Open work that nginx makes unnecessary: website symlinks (#68), timeouts (#71), the request log (#74, a draft), and most of running the daemon as its own user (#72, whose user and permissions the panel keeps). The 421 fix (#73) is merged and goes with the daemon.
- `src/serve/probe.rs` stays: `check` still probes the public names from outside.

### Install and upgrade

- Install adds `nginx` and `libnginx-mod-stream` to its packages.
- Debian's `nginx` package starts nginx as soon as it is installed, with its default site on port 80. On a server that runs the daemon, that start fails, because the daemon holds ports 443 and 80. So `apply` masks `nginx.service` before installing the packages, writes `nginx.conf` and checks it, then stops the daemon, unmasks and starts nginx, and starts the panel's unit. Websites and webmail are down for a second or two, once.
- `apply` removes `posthold-serve.service` after nginx answers, and a second `apply` prints only `apply: done`.
- `restore` and `install` take the same path.

### Testing

The test bed covers:
- a fresh install;
- an upgrade from a release with the daemon;
- a client's address reaching Stalwart through PROXY v1 (Stalwart's log), and reaching the access log through the socket;
- webmail and JMAP through the passthrough, and IMAP IDLE held open past the timeouts;
- websites, `www.` redirects, port 80, unknown names, no SNI;
- the panel's sign-in and a queued request;
- one HTTP/2 connection reused across `example.org`, `www.` and `admin.`;
- a symlink out of a site refused;
- a renewal reloading nginx;
- `apply` twice, `check` clean, backup and restore.

### Open questions

- Whether Posthold writes the whole `nginx.conf` (proposed) or a file in `conf.d`, which leaves room for the operator's own sites but means nginx also reads files Posthold doesn't write.
- Whether to log `stream` connections (one line each, for Stalwart's traffic).
- HTTP/3: needs nginx's QUIC support and UDP 443 open in the firewall; not in the first version.

## Migration from Mail-in-a-Box

`posthold migrate` imports a Mail-in-a-Box data directory (`/home/user-data`) into a running Posthold server, through the same typed Stalwart interface as `posthold apply`. Users keep their passwords, because Stalwart verifies Mail-in-a-Box's SHA512-CRYPT hashes as they are. The source is either the live server's directory, copied with rsync, or a Mail-in-a-Box backup restored with duplicity and its `secret_key.txt`.

| Mail-in-a-Box | Posthold | Prototype result |
| --- | --- | --- |
| Users in `mail/users.sqlite`, SHA512-CRYPT | Stalwart users with the same hash | 3 users; old passwords log in, a wrong one gets HTTP 401 |
| `admin` privilege, quota | Admin role, `maxDiskQuota` | Migrated |
| Alias to one local user | Alias address on that user | `info@` delivered to alice |
| Alias to several or outside addresses | Stalwart mailing list | `team@` delivered to alice and bob |
| Catch-all `@domain` | The domain's catch-all address | `anything@example.org` delivered to carol |
| Maildir++ folders and flags | Mailboxes and keywords; Sent, Drafts, Trash, Spam and Archive map to roles; nested folders kept | 1,200 messages in 1.2 s; every folder count and all 130 flagged messages match |
| Nextcloud contacts and calendars (`owncloud/owncloud.db`) | CardDAV and CalDAV, as the user's default books; Nextcloud's system address book (its list of accounts) is left out | 5 contacts and 3 events |
| Send-only alias (permitted senders, no destination) | Not migrated; reported | Reported |
| TOTP secrets | Not migrated; reported | See below |
| `dns/custom.yaml` | Reported; belongs in `posthold.toml` | Reported |
| DKIM selector `mail` | Replaced by Stalwart's keys | Reported |

TOTP is deliberately left behind. In Mail-in-a-Box it protects only the control panel. In Stalwart, a TOTP on the password also gates IMAP, SMTP and JMAP logins: in the prototype, a migrated TOTP made the user's mail client login fail with HTTP 402 (second factor required). Users re-enroll after creating app passwords for their mail clients.

Cutover:

1. Install Posthold on a new server with the same domains in `posthold.toml`.
2. Copy `/home/user-data` and run `posthold migrate`.
3. At the registrar, point the NS and glue records at the server and set the DS record `posthold check` prints.
4. After the old NS records expire from caches, run `posthold migrate` again for mail that reached the old server in between. A repeat run skips what an earlier one imported: users and lists that exist, and messages already in the same mailbox, matched by Message-ID (or, without one, by arrival time and size). Contacts and calendars are written to the same addresses again. Flags changed on the old server in between are not carried over.

## Prototype results

A prototype answered all six open questions on 2026-12-16. It ran Stalwart 1.3.0, Knot 3.3.4 and Bulwark Lite 1.23.0 on Ubuntu 24.04, driven by a Rust `posthold` binary of about 900 lines with `apply`, `check` and `migrate`. The data came from a synthetic Mail-in-a-Box directory: 3 users, 2 domains, 1,200 messages, aliases, contacts and calendars.

| Question | Answer | Evidence |
| --- | --- | --- |
| Can Posthold use Stalwart's `registry` crate outside Stalwart's workspace, without enterprise features? | Yes, with Rust 1.98 or newer and the four rules under the typing model | `posthold apply` and `posthold check` run on it |
| Can `x:Bootstrap` finish setup with no browser? | Yes, with one `x:Bootstrap/set` call | It returned the admin credentials; after a restart, Stalwart published 20 records into Knot |
| Can Knot create a zone from an update alone? | No; the control socket can | The update got SERVFAIL; a `knotc` transaction created and signed the zone with no zone file |
| Does Bulwark Lite run when Stalwart serves it? | Yes, at `/webmail` | HTTP 200 on 443 with the `bulwark-lite-stalwart.zip` bundle |
| What are the minimum RAM and disk? | Stalwart: 160–190 MB resident when idle, 300 MB peak at first start. Knot: 10 MB | Binary 163 MB; fresh data 111 MB; the 1,200-message import peaked at 205 MB |
| Does `knotc zone-backup` include the signing keys? | Yes. Records only with `+journal` | Restore brought back the same key tag (24171) |

Still open:

- [x] Can a repeat `posthold migrate` skip messages already imported, matching on Message-ID per mailbox? Yes: against a real Mail-in-a-Box backup on 17 December 2026, a second run imported only the one message added in between and skipped 712; Stalwart then held 713.
- [ ] How well does the restic format deduplicate Stalwart's nightly full backups with compression off?
- [ ] How do RAM and disk grow with real mailbox sizes? The prototype only measured a few megabytes of mail.
- [ ] Does `preserve_hostname` keep the hostname across a reboot on Hetzner Cloud?
- [ ] Is Stalwart’s 60 second `dns.record-propagation-timeout` enough for ACME validations right after delegation?
- [ ] Does Stalwart’s OAuth sign-in tell the panel that a user is an admin?
- [x] Does `mail.posthold.org` get its certificates by DNS-01? Yes: Stalwart holds a Let’s Encrypt certificate for `*.posthold.org`, and wildcards are only issued by DNS-01.
- [x] Does Stalwart take the client IP from a PROXY v2 header on a loopback https listener? Yes: a webmail login through the daemon logged the browser’s public address (17 December 2026).

Risks:

- **Port 25 and IP reputation.** Many cloud providers block outbound port 25, and some IP ranges are already blocklisted. Posthold can detect both but fix neither.
- **Release coupling.** Stalwart shipped 1.0 in October 2026 and 1.3.0 in December 2026. Every Stalwart release needs a Posthold release, because the types are pinned.
- **Enterprise fields in the release binary.** The binary Posthold installs includes Stalwart's enterprise schema, which is under the Stalwart Enterprise License. Posthold stays AGPL by never compiling that feature, so it relies on Stalwart keeping those fields optional.
- **Runtime downloads.** Stalwart downloads its WebUI and the Bulwark bundle from GitHub when it starts or updates applications. The server needs outbound HTTPS, and Posthold pins both URLs.
- **Submission on port 465 only.** Older mail clients that try only port 587 need manual setup.
- **Registrars without DNSSEC or glue support.** Such domains cannot use the server as their nameserver.
- **The daemon sits in front of webmail.** If `posthold serve` stops, webmail, JMAP and autoconfig stop with it; SMTP and IMAP do not. It runs under systemd with automatic restarts, and its routing code stays small.

## Sources

- [Stalwart README](https://github.com/stalwartlabs/stalwart) and [CHANGELOG](https://github.com/stalwartlabs/stalwart/blob/main/CHANGELOG.md), read 2026-12-16 at version 1.3.0
- Stalwart registry schema: `crates/registry/src/schema/structs.rs` and `enums.rs` (`Domain`, `DnsManagement`, `DnsServerTsig`, `DnsRecordType`, `Bootstrap`, `DataRetention`)
- Stalwart DNS records: `crates/common/src/network/dns/records.rs`; password schemes: `crates/directory/src/core/secret.rs`
- [stalwartlabs/dns-update](https://github.com/stalwartlabs/dns-update)
- [Knot DNS configuration reference](https://github.com/CZ-NIC/knot/blob/master/doc/reference.rst) (`update-type`, `single-type-signing`, `ksk-lifetime`, `cds-cdnskey-publish`, `journal-content`, `zonefile-sync`)
- [Bulwark webmail](https://github.com/bulwarkmail/webmail) and [Install on Stalwart](https://github.com/bulwarkmail/website/blob/main/docs/deployment/stalwart-app.md)
- [Mail-in-a-Box source](https://github.com/mail-in-a-box/mailinabox): `setup/mail-users.sh` (schema), `setup/mail-dovecot.sh` (Maildir layout), `management/backup.py` (duplicity)
- [Mail-in-a-Box panel and web hosting](https://github.com/mail-in-a-box/mailinabox/tree/main/management): `management/daemon.py`, `management/auth.py`, `management/web_update.py`, `conf/nginx-primaryonly.conf`
- Stalwart ACME and applications: `crates/jmap/src/registry/mapping/bootstrap.rs`, `crates/common/src/manager/application.rs`
- [Mail-in-a-Box](https://mailinabox.email/)
