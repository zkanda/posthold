# Test bed

Debian 13 test servers in rootless podman, with a fake internet around them:
enough to run `install`, `apply`, `check`, `backup setup` and `restore` end to
end without a real server. No root and no sudo needed.

```bash
cargo build --release
tests/bed/bed.sh up                # networks, images, fakenet, Pebble, moto
tests/bed/bed.sh server ph1 10     # a test server at 45.89.0.10
tests/bed/bed.sh exec ph1 posthold install
tests/bed/bed.sh down              # remove it all; images and the Stalwart download stay
```

`tests/bed/bed.sh test` runs all of it in one go, on fresh servers: install
on ph1, a second `apply` that must print only `apply: done`, `check`, backup
setup and a backup into a new bucket, then a restore onto ph2 with ph1
stopped, and `apply` and `check` there. Before the backup, the bed adds
`pending.test` to the file without applying it. SSH passwords stay on where root has no usable key (ph1) and go off where it has one (ph2). Restore must create that
zone and preserve the original signing key for `example.test`.
Last, it migrates a synthetic
Mail-in-a-Box into ph2 twice, with changes in between (`bed.sh migrate ph2`
runs that part alone, on a server just installed). It stops at the first failure. Run it
before each release. It isn't in CI: runs there failed now and then for
reasons of the bed's own.

Every command in a test server orders from Pebble, through `bed.sh exec` or
a plain `podman exec`: `server` sets `POSTHOLD_ACME_DIRECTORY` on the
container, and on Posthold's units.

Re-running `up` rebuilds the images and restarts fakenet. A running Pebble and moto are kept, because their accounts, orders and buckets exist only in memory. Servers live at .10 and .11 only; those are the addresses fakenet knows.

## What runs where

| Address | Container | What |
| --- | --- | --- |
| 45.89.0.2, 2a0e:89::2 | `fakenet` | The servers' only resolver, from unbound: fake MX for gmail.com and outlook.com, PTR records for the servers, `example.test` sent to the server's own Knot, and everything else forwarded for real. It is also the MX preflight greets on port 25. |
| 45.89.0.3, 2a0e:89::3 | `pebble` | ACME. It checks DNS-01 through fakenet. |
| 10.89.1.2 | `moto` | S3 with object lock, on port 5000. It keeps nothing once stopped. |
| 45.89.0.10, .11 | test servers | Debian 13 booting systemd, with `posthold`, `stalwart` and Pebble's root copied in. Also at 2a0e:89::10 and ::11: the public network is dual-stack, and fakenet has their IPv6 PTR records too. |

The rules behind these addresses:
- **Servers sit in a routable range.** Posthold refuses a private IPv4 for a server. Inside the bed this hides only the real 45.89.0.0/24.
- **moto sits on a private network.** Posthold accepts an `http://` S3 endpoint only at a private address.
- **The public network is dual-stack.** A bed brought up before it was keeps its IPv4-only network until `down`.
- **Both networks run with `--disable-dns`.** Otherwise podman's own resolver answers in place of fakenet, and adds container names to the reverse lookups preflight reads.

## Install answers

Press Enter for the hostname and the domain (`mail.example.test`, `example.test`). Then answer:
- Admin email: `admin@elsewhere.test`
- IPv4: `45.89.0.10`
- IPv6: Enter for the detected `2a0e:89::10`, or `none` for IPv4 only
- Then Enter after the delegation steps.

To pipe the answers instead:

```bash
printf '\n\nadmin@elsewhere.test\n45.89.0.10\n\n\n' | tests/bed/bed.sh exec ph1 posthold install
```

## Backups and restore

```bash
tests/bed/bed.sh exec ph1 curl -fsS -X PUT -H 'x-amz-bucket-object-lock-enabled: true' http://10.89.1.2:5000/phbackup
tests/bed/bed.sh exec ph1 posthold backup setup   # http://10.89.1.2:5000, us-east-1, phbackup, any keys
tests/bed/bed.sh server ph2 11
podman stop ph1
tests/bed/bed.sh exec ph2 posthold restore        # same answers, the password from ph1's backup.toml, IPv4 45.89.0.11, IPv6 2a0e:89::11
```

`server` points fakenet's `example.test` at the newest server alone, as a real move changes the glue. Stop the old server before restoring all the same: both would send mail as mail.example.test.

## Known limits

- **Stalwart's own certificate comes from Pebble too.** Its bootstrap always tries Let's Encrypt production, which refuses the `.test` contact address. `apply`, which `install` runs, then registers Stalwart with Pebble instead. `server` puts Pebble's two roots in the system store: Stalwart's ACME client and `check` trust that store. Pebble's issuing root is new each time Pebble starts, so after `down`, create the servers again.
- **fakenet caches nothing, and Pebble rejects no nonces.** A cached `_acme-challenge` value made Pebble see the previous challenge. Stalwart's ACME client doesn't retry the badNonce errors Pebble sends by default (5% of requests).
- **Mail to other domains stays queued.** Stalwart validates DNSSEC from the real root, which proves that fakenet's `.test` names don't exist. So `posthold report`'s mail is queued but never delivered; look for `queue.authenticated-message-queued` in Stalwart's log, and for the copy in the admin account's Sent mailbox.
- **Pebble doesn't check CAA.** CAA mistakes show only against real Let's Encrypt.
- **The host can't reach the containers' addresses under rootless podman.** Probe from inside a container:

```bash
podman exec ph1 curl -sk --resolve example.test:443:127.0.0.1 https://example.test/
```
