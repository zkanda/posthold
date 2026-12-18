# Security

Posthold runs a mail server, a nameserver and a web server facing the
internet. Please report a security problem privately, not in a public issue.

## Reporting

Use GitHub's private reporting:
[Report a vulnerability](https://github.com/zkanda/posthold/security/advisories/new).

Include what an attacker can do, the steps to show it, and the Posthold
version (`posthold --version`). You should hear back within a week. Once a
fix is released, the advisory is published with credit, unless you prefer
otherwise.

## Supported versions

Only the latest release gets fixes. Posthold is early software; upgrade to
the newest release before reporting.

## In scope

- `posthold` itself: install, apply, check, backup, restore, migrate.
- `posthold panel` at `admin.<primary domain>`, and the requests it queues
  for root.
- The `nginx.conf` Posthold writes: the name routing on ports 443 and 80,
  websites and redirects.
- The other configuration Posthold writes: firewall rules, `knot.conf`, systemd
  units, file permissions, and Stalwart's settings that Posthold sets.

Problems in Stalwart, Knot DNS, Bulwark or Debian themselves belong to those
projects. Report them there; if Posthold's defaults make one worse, report
that here too.
