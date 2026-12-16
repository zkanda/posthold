# posthold prototype

Answers the open questions in the design doc "Stalwart + Knot mail box: design".
Not production code: paths under `/opt/proto` are hard-coded.

```
posthold apply   <posthold.toml>                reconcile Knot and Stalwart with posthold.toml
posthold check   <posthold.toml>                type drift, served DNS records, DS record
posthold migrate <posthold.toml> <user-data>    import a Mail-in-a-Box /home/user-data
```

- `src/config.rs`: `Config`, the typed `posthold.toml`
- `src/stalwart.rs`: JMAP registry client over Stalwart's own `registry` crate (tag v1.3.0)
- `src/knot.rs`: typed `knot.conf` rendering and control-socket record transactions
- `src/miab.rs`: Mail-in-a-Box migration (users, aliases, Maildir, Nextcloud DAV)
- `tests/make_miab_fixture.py`: builds a synthetic Mail-in-a-Box data directory

Test bed used: Stalwart 1.3.0 release binary, Knot 3.3.4 (Ubuntu 24.04 package),
Bulwark Lite 1.23.0, Rust 1.100 (1.98 or newer required by Stalwart's crates).
