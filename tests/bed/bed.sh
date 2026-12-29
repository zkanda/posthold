#!/usr/bin/env bash
# The Posthold test bed on rootless podman. See README.md.
#
#   tests/bed/bed.sh up                  networks, images, fakenet, Pebble, moto
#   tests/bed/bed.sh server ph1 10       a test server at 45.89.0.10 and 2a0e:89::10 (10 or 11), binaries copied in
#   tests/bed/bed.sh exec ph1 posthold install   a command on it, pointed at Pebble
#   tests/bed/bed.sh down                remove every container and network
#   tests/bed/bed.sh migrate ph1         a synthetic Mail-in-a-Box, migrated twice into a server just installed
#   tests/bed/bed.sh test                all of it, scripted: install, apply twice, check, backup, restore, migrate
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../.." && pwd)
cache=${XDG_CACHE_HOME:-$HOME/.cache}/posthold-bed

# Addresses: the "public" network uses a routable range, because Posthold
# refuses private addresses as a server's IPv4. moto sits on a private one,
# because Posthold allows http:// S3 endpoints only at private addresses.
pub_net=phnet;  pub_prefix=45.89.0
# The same network's IPv6 range: a server at .10 is also at 2a0e:89::10.
pub6_prefix=2a0e:89:
priv_net=phpriv; priv_prefix=10.89.1
fakenet_ip=$pub_prefix.2
pebble_ip=$pub_prefix.3
# Fixed IPv6 addresses too: left to podman, fakenet or Pebble can take the
# test servers' ::10 or ::11.
fakenet_ip6=$pub6_prefix:2
pebble_ip6=$pub6_prefix:3
moto_ip=$priv_prefix.2

stalwart_url=$(sed -n '/STALWART_URL/,/;/s/.*"\(https:[^"]*\)".*/\1/p' "$repo/src/release.rs")
stalwart_sha=$(sed -n 's/.*STALWART_SHA256: &str = "\([0-9a-f]*\)".*/\1/p' "$repo/src/release.rs")

# Every posthold command in the bed orders from Pebble, never Let's Encrypt.
acme_env=(POSTHOLD_ACME_DIRECTORY=https://pebble:14000/dir POSTHOLD_ACME_ROOT=/root/pebble.minica.pem)

say() { printf '\n== %s\n' "$*"; }

up() {
  say "networks"
  # No podman DNS: it would answer in place of fakenet and add container
  # names to reverse lookups, which preflight reads.
  podman network exists $pub_net || podman network create --disable-dns --ipv6 --subnet $pub_prefix.0/24 --gateway $pub_prefix.1 \
    --subnet $pub6_prefix:/64 --gateway $pub6_prefix:1 $pub_net
  podman network exists $priv_net || podman network create --disable-dns --subnet $priv_prefix.0/24 --gateway $priv_prefix.1 $priv_net

  say "images"
  podman build -q -t posthold-deb13 -f "$here/Containerfile.server" "$here"
  podman build -q -t posthold-fakenet -f "$here/Containerfile.fakenet" "$here"

  say "fakenet ($fakenet_ip): resolver and fake MX"
  podman rm -f fakenet >/dev/null 2>&1 || true
  podman run -d --name fakenet --network $pub_net:ip=$fakenet_ip,ip=$fakenet_ip6 posthold-fakenet

  # Pebble and moto keep their accounts, orders and buckets in memory only:
  # a running one is kept, or the servers' stored ACME accounts and backups
  # would point at state that no longer exists.
  say "Pebble ($pebble_ip): ACME, checking DNS-01 through fakenet"
  start_once pebble --network $pub_net:ip=$pebble_ip,ip=$pebble_ip6 -e PEBBLE_VA_NOSLEEP=1 -e PEBBLE_WFE_NONCEREJECT=0 \
    ghcr.io/letsencrypt/pebble:latest -config test/config/pebble-config.json -dnsserver $fakenet_ip:53

  say "moto ($moto_ip): S3 with object lock"
  start_once moto --network $priv_net:ip=$moto_ip docker.io/motoserver/moto:latest

  stalwart_binary >/dev/null
  say "ready; next: $0 server ph1 10"
}

# Starts a container unless it is already running.
start_once() {
  local name=$1; shift
  if [ "$(podman inspect -f '{{.State.Running}}' "$name" 2>/dev/null)" = true ]; then
    echo "$name already running; kept"
    return
  fi
  podman rm -f "$name" >/dev/null 2>&1 || true
  podman run -d --name "$name" "$@"
}

# Stalwart's release binary, downloaded once and checked against the pin.
stalwart_binary() {
  mkdir -p "$cache"
  local tgz="$cache/stalwart-$stalwart_sha.tar.gz"
  if [ ! -f "$tgz" ]; then
    curl -fsSL -o "$tgz.part" "$stalwart_url"
    echo "$stalwart_sha  $tgz.part" | sha256sum -c --quiet
    mv "$tgz.part" "$tgz"
  fi
  # One extracted binary per pinned archive, so a changed pin never reuses another.
  local bin="$cache/stalwart-$stalwart_sha"
  if [ ! -x "$bin" ]; then
    tar -xzf "$tgz" -C "$cache" stalwart
    mv "$cache/stalwart" "$bin"
    chmod 0755 "$bin"   # the archive stores it as 0644
  fi
  echo "$bin"
}

server() {
  local name=${1:?name} octet=${2:?last octet: 10 or 11}
  # fakenet has PTR records and the example.test delegation for these two only.
  case $octet in 10|11) ;; *) echo "octet must be 10 or 11: fakenet/unbound.conf knows only those" >&2; exit 2 ;; esac
  local bin=$repo/target/release/posthold
  [ -x "$bin" ] || { echo "build first: cargo build --release" >&2; exit 1; }

  say "$name at $pub_prefix.$octet, $pub6_prefix:$octet and $priv_prefix.$octet"
  podman rm -f "$name" >/dev/null 2>&1 || true
  podman run -d --name "$name" --privileged --systemd=always \
    --network $pub_net:ip=$pub_prefix.$octet,ip=$pub6_prefix:$octet --network $priv_net:ip=$priv_prefix.$octet \
    --hostname mail.example.test --dns $fakenet_ip "${acme_env[@]/#/--env=}" posthold-deb13
  # Both zones go to this server alone, including one first applied on restore.
  printf 'stub-zone:\n  name: "%s."\n  stub-addr: %s.%s\n' example.test "$pub_prefix" "$octet" pending.test "$pub_prefix" "$octet" |
    podman exec -i fakenet tee /etc/unbound/example-test.conf >/dev/null
  podman kill -s HUP fakenet >/dev/null
  podman cp "$bin" "$name:/usr/local/bin/posthold"
  podman cp "$(stalwart_binary)" "$name:/usr/local/bin/stalwart"
  podman cp pebble:/test/certs/pebble.minica.pem "$name:/root/pebble.minica.pem"
  # Stalwart's ACME client and check's trust test use the system store: Pebble's
  # API certificate (minica) and the root it issues under, which is new each
  # time Pebble starts.
  podman exec "$name" sh -c '
    cp /root/pebble.minica.pem /usr/local/share/ca-certificates/pebble-minica.crt &&
    curl -fsS --cacert /root/pebble.minica.pem https://pebble:15000/roots/0 > /usr/local/share/ca-certificates/pebble-root.crt &&
    update-ca-certificates >/dev/null'
  # Posthold's services use Pebble too, once install writes their units: the
  # hourly renewal orders from it, and the checks the report and the panel's
  # queue run expect its account in the CAA records.
  local unit dropin
  for unit in posthold-renew posthold-report posthold-queue; do
    dropin=/etc/systemd/system/$unit.service.d
    podman exec "$name" mkdir -p $dropin
    printf '[Service]\nEnvironment=%s %s\n' "${acme_env[@]}" | podman exec -i "$name" tee $dropin/pebble.conf >/dev/null
  done

  cat <<EOF

Install (answers: Enter, Enter, admin@elsewhere.test, $pub_prefix.$octet, Enter or none for IPv6, Enter):
  $0 exec $name posthold install
S3 bucket with object lock, then backup setup (endpoint http://$moto_ip:5000,
region us-east-1, bucket phbackup, any keys):
  $0 exec $name curl -fsS -X PUT -H 'x-amz-bucket-object-lock-enabled: true' http://$moto_ip:5000/phbackup
  $0 exec $name posthold backup setup
EOF
}

# A command on a test server, pointed at Pebble; interactive from a terminal.
run() {
  local name=${1:?name}; shift
  local flags=(-i)
  [ -t 0 ] && flags+=(-t)
  podman exec "${flags[@]}" "$name" "$@"
}

down() {
  # Everything on the bed's networks, whichever image it came from.
  local names
  names=$( { podman ps -a --filter network=$pub_net --format '{{.Names}}'; podman ps -a --filter network=$priv_net --format '{{.Names}}'; } 2>/dev/null | sort -u)
  [ -z "$names" ] || podman rm -f $names >/dev/null
  for net in $pub_net $priv_net; do
    if podman network exists $net; then podman network rm $net >/dev/null; fi
  done
  echo "test bed removed; images and $cache are kept"
}

fail() { echo "FAILED: $*" >&2; exit 1; }

# One command's output on a server, with nothing on its stdin.
out() { run "$@" </dev/null 2>&1; }

# Whether a server's sshd has this setting.
sshd_says() { grep -qx "$2" <<<"$(out "$1" sshd -T)"; }

# What port 25 presents, to a client that asks for mail.example.test or for no name.
smtp_cert() {
  out "$1" sh -c "echo QUIT | openssl s_client -connect 127.0.0.1:25 -starttls smtp $2 2>/dev/null | openssl x509"
}

# DANE: the record for port 25 names the key that port 25 presents.
dane_matches() {
  local key
  key=$(smtp_cert "$1" '-servername mail.example.test' | openssl x509 -noout -pubkey | openssl pkey -pubin -outform DER | sha256sum | cut -d' ' -f1)
  grep -qi "TLSA[[:space:]]*3 1 1 $key" <<<"$(out "$1" knotc zone-read example.test _25._tcp.mail.example.test. TLSA | tr -d '()')"
}

# Migrates a synthetic Mail-in-a-Box into a server, twice, with changes in
# between: tests/bed/migrate.sh has the expectations.
migrate() {
  local name=${1:?name} tmp
  tmp=$(mktemp -d)
  python3 "$repo/tests/make_miab_fixture.py" "$tmp/miab" 16 >/dev/null || fail "building the fixture"
  cp -a "$tmp/miab" "$tmp/miab-later"
  python3 "$repo/tests/make_miab_fixture.py" --later "$tmp/miab-later" || fail "building the later fixture"
  podman exec "$name" rm -rf /root/miab /root/miab-later
  podman cp "$tmp/miab" "$name:/root/miab" && podman cp "$tmp/miab-later" "$name:/root/miab-later" &&
    podman cp "$here/migrate.sh" "$name:/root/migrate.sh" || fail "copying the fixture"
  rm -rf "$tmp"
  # The fixture's second domain.
  podman exec "$name" sed -i '/"example.org"/!s/^domains = \(.*\)\]$/domains = \1, "example.org"]/' /etc/posthold/posthold.toml
  out "$name" posthold apply >/dev/null || fail "apply with example.org"
  out "$name" bash /root/migrate.sh || fail "migrate"
}

# The README's whole sequence on fresh servers, stopping at the first
# failure: install, a second apply that changes nothing, check, backup
# setup and a backup, then a restore onto a second server.
test_all() {
  [ -x "$repo/target/release/posthold" ] || fail "build first: cargo build --release"
  up
  # Fresh servers: nothing left from an earlier run.
  podman rm -f ph1 ph2 >/dev/null 2>&1 || true
  server ph1 10 >/dev/null

  # As some cloud images do: this key signs nobody in, so passwords stay on.
  local key
  key=$(out ph1 sh -c 'ssh-keygen -q -t ed25519 -N "" -f /root/bed && cat /root/bed.pub') || fail "making an SSH key: $key"
  out ph1 sh -c 'install -d -m 700 /root/.ssh && (printf "command=\"echo use another user\" "; cat /root/bed.pub) > /root/.ssh/authorized_keys'

  say "ph1: install"
  printf '\n\nadmin@elsewhere.test\n%s.10\n\n\n' $pub_prefix | run ph1 posthold install || fail "install"

  say "ph1: a second apply changes nothing"
  local again
  again=$(out ph1 posthold apply) || fail "apply: $again"
  [ "$again" = "apply: done" ] || fail "second apply printed more than 'apply: done':"$'\n'"$again"

  say "ph1: validate"
  out ph1 posthold validate | grep -q 'is valid' || fail "validate on ph1"

  say "ph1: check"
  out ph1 posthold check || fail "check on ph1"

  say "ph1: SSH still accepts passwords, as root has no usable key"
  sshd_says ph1 'passwordauthentication yes' || fail "install turned SSH passwords off without a usable key"
  grep -q '^warn system: SSH accepts passwords, and root has no SSH key' <<<"$(out ph1 posthold check)" || fail "expected an SSH warning"

  say "ph1: other servers must encrypt: DANE and MTA-STS"
  dane_matches ph1 || fail "the TLSA record is not port 25's key"
  grep -q '^mode: enforce' <<<"$(out ph1 curl -fsS --resolve mta-sts.example.test:443:127.0.0.1 https://mta-sts.example.test/.well-known/mta-sts.txt)" ||
    fail "MTA-STS is not enforced"

  say "ph1: a kernel update waits for a reboot"
  out ph1 touch /run/reboot-required
  grep -q '^warn system: a security update needs a reboot' <<<"$(out ph1 posthold check)" || fail "expected a reboot warning"
  out ph1 rm /run/reboot-required

  say "ph1: repair live firewall drift with the file still correct"
  out ph1 nft add counter inet posthold bed_unused >/dev/null
  # The extra rule leaves accepted traffic unchanged.
  out ph1 nft add rule inet posthold input counter name bed_unused >/dev/null
  local report
  if report=$(out ph1 posthold check); then fail "check missed live firewall drift"; fi
  grep -q '^FAIL firewall:' <<<"$report" || fail "expected a firewall finding"
  out ph1 posthold apply || fail "repair live firewall drift"
  out ph1 posthold check || fail "firewall still differs after apply"

  say "ph1: change a custom TTL and back up a TXT beside SPF"
  # A value already in the zone stays with its original writer.
  out ph1 knotc zone-begin example.test
  out ph1 knotc zone-set example.test external.example.test. 900 TXT '"external"'
  out ph1 knotc zone-commit example.test
  run ph1 tee -a /etc/posthold/posthold.toml >/dev/null <<'RECORDS'

[[record]]
name = "external.example.test"
type = "TXT"
value = "external"
ttl = 300

[[record]]
name = "ttl.example.test"
type = "TXT"
value = "ttl-test"
ttl = 300

[[record]]
name = "example.test"
type = "TXT"
value = "posthold-bed-verify"

[[record]]
name = "older.example.test"
type = "A"
value = "45.89.0.10"
RECORDS
  out ph1 posthold apply || fail "adding test records"
  out ph1 sed -i 's/^ttl = 300$/ttl = 600/' /etc/posthold/posthold.toml
  if report=$(out ph1 posthold check); then fail "check missed TTL drift"; fi
  grep -q '^FAIL dns:' <<<"$report" || fail "expected TTL drift"
  out ph1 posthold apply || fail "changing TTL"
  out ph1 knotc zone-read example.test ttl.example.test. TXT | grep -Eq '[[:space:]]600[[:space:]]+TXT' || fail "TTL still differs"

  say "ph1: restore a missing SPF through Stalwart, preserving its neighbor"
  out ph1 knotc zone-begin example.test
  out ph1 knotc zone-unset example.test example.test. TXT
  out ph1 knotc zone-set example.test example.test. 300 TXT '"posthold-bed-verify"'
  out ph1 knotc zone-commit example.test
  if report=$(out ph1 posthold check); then fail "check missed missing SPF"; fi
  grep -q '^FAIL dns:' <<<"$report" || fail "expected a DNS finding"
  local repaired published
  repaired=$(out ph1 posthold apply) || fail "SPF publication: $repaired"
  # apply waits for Stalwart's task, so the SPF is back when it returns.
  grep -q '^stalwart: published example.test TXT again' <<<"$repaired" || fail "apply did not report the SPF:"$'\n'"$repaired"
  published=$(out ph1 knotc zone-read example.test example.test. TXT)
  [[ $published == *v=spf1* && $published == *posthold-bed-verify* ]] || fail "SPF or custom TXT missing"
  repaired=$(out ph1 posthold apply) || fail "apply after the SPF: $repaired"
  [ "$repaired" = "apply: done" ] || fail "apply after the SPF printed more than 'apply: done':"$'\n'"$repaired"

  say "ph1: finish a Knot reload interrupted after writing its configuration"
  printf '%s\n' '[{"reload":"knot.service"}]' | run ph1 tee /run/posthold-pending.json >/dev/null
  if report=$(out ph1 posthold check); then fail "check missed a pending reload"; fi
  grep -q '^FAIL dns: .*knot.service' <<<"$report" || fail "expected a pending reload"
  out ph1 posthold apply || fail "retry Knot reload"
  out ph1 posthold check || fail "check after reload"

  say "ph1: load the webmail again after its unpacked files are gone"
  out ph1 sh -c 'test -n "$(find /var/lib/stalwart/tmp -type f | head -1)"' || fail "Stalwart did not unpack into /var/lib/stalwart/tmp"
  out ph1 find /var/lib/stalwart/tmp -type f -delete
  if report=$(out ph1 posthold check); then fail "check missed the webmail's missing files"; fi
  grep -q '^FAIL stalwart: webmail: ' <<<"$report" || fail "expected a webmail finding"
  repaired=$(out ph1 posthold apply) || fail "webmail reload: $repaired"
  grep -q '^stalwart: webmail reloaded' <<<"$repaired" || fail "apply did not reload the webmail:"$'\n'"$repaired"
  out ph1 posthold check || fail "check after the webmail reload"

  # A new bucket each run: moto keeps buckets for as long as it runs.
  local bucket=phbackup-$(date +%s) answers
  answers=$(printf 'http://%s:5000\nus-east-1\n%s\ntest\ntest\n' $moto_ip "$bucket")
  say "ph1: backup setup and a backup into $bucket"
  out ph1 curl -fsS -X PUT -H 'x-amz-bucket-object-lock-enabled: true' "http://$moto_ip:5000/$bucket" >/dev/null || fail "creating $bucket"
  printf '%s\n' "$answers" | run ph1 posthold backup setup || fail "backup setup"
  local signing_key
  signing_key=$(out ph1 knotc zone-read example.test example.test. DNSKEY | awk '/DNSKEY[[:space:]]+257 /{print $NF}' | sort)
  [ -n "$signing_key" ] || fail "no signing key before backup"
  say "ph1: a saved domain addition has not reached Knot yet"
  out ph1 sed -i 's/^domains = .*/domains = ["example.test", "pending.test"]/' /etc/posthold/posthold.toml
  if out ph1 knotc zone-status pending.test >/dev/null; then fail "pending zone already exists"; fi
  report=$(out ph1 posthold backup) || fail "backup with pending zone: $report"
  grep -q '^backup: pending.test is pending' <<<"$report" || fail "pending zone not reported"

  # The old server stops before the restore, as on a real move.
  local password
  password=$(podman exec ph1 sed -n 's/^password = "\(.*\)"$/\1/p' /etc/posthold/backup.toml)
  [ -n "$password" ] || fail "no repository password in ph1's backup.toml"
  server ph2 11 >/dev/null
  podman stop ph1 >/dev/null

  out ph2 sh -c 'ssh-keygen -q -t ed25519 -N "" -f /root/bed && install -d -m 700 /root/.ssh && cp /root/bed.pub /root/.ssh/authorized_keys' ||
    fail "making an SSH key on ph2"

  say "ph2: restore"
  printf '%s\n%s\n%s.11\n\n' "$answers" "$password" $pub_prefix | run ph2 posthold restore || fail "restore"

  [ "$(out ph2 knotc zone-read example.test example.test. DNSKEY | awk '/DNSKEY[[:space:]]+257 /{print $NF}' | sort)" = "$signing_key" ] || fail "signing key changed across restore"
  out ph2 knotc zone-read pending.test pending.test. SOA | grep -q 'SOA' || fail "restore did not apply pending zone"
  [ "$(out ph2 dig +short A older.example.test @127.0.0.1)" = "$pub_prefix.11" ] || fail "a record that pointed at the old server did not move"
  say "ph2: a second apply changes nothing, and check"
  again=$(out ph2 posthold apply) || fail "apply on ph2: $again"
  [ "$again" = "apply: done" ] || fail "apply on ph2 printed more than 'apply: done':"$'\n'"$again"
  out ph2 posthold check || fail "check on ph2"

  say "ph2: SSH accepts root's key and no password"
  sshd_says ph2 'passwordauthentication no' || fail "restore left SSH passwords on"
  grep -q '^ok   system: SSH accepts keys only' <<<"$(out ph2 posthold check)" || fail "expected SSH to accept keys only"
  local ssh_to=(ssh -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null)
  out ph2 "${ssh_to[@]}" -i /root/bed root@127.0.0.1 true || fail "root's key does not sign in"
  # The running daemon, not only its files: it must not offer passwords.
  report=$(out ph2 "${ssh_to[@]}" -o PubkeyAuthentication=no root@127.0.0.1 true) && fail "signed in without a key"
  grep -q 'Permission denied (publickey)' <<<"$report" || fail "sshd still offers another way in: $report"

  say "ph2: the second domain gets a certificate for mail setup"
  # Ordered by the restore's apply, once the domain was delegated here.
  local tries
  for tries in $(seq 30); do
    report=$(out ph2 posthold check) || fail "check while pending.test's certificate is ordered:"$'\n'"$report"
    grep -q '^ok   stalwart: mail setup certificate for pending.test' <<<"$report" && break
    [ "$tries" -lt 30 ] || fail "no mail setup certificate for pending.test:"$'\n'"$(grep pending.test <<<"$report")"
    sleep 3
  done
  out ph2 curl -fsS --resolve autoconfig.pending.test:443:127.0.0.1 \
    'https://autoconfig.pending.test/mail/config-v1.1.xml?emailaddress=me@pending.test' | grep -q '<hostname>mail.example.test' ||
    fail "autoconfig for pending.test"

  say "ph2: with two certificates, port 25 presents the server's own"
  dane_matches ph2 || fail "the TLSA record is not port 25's key"
  # Stalwart picks at random without a default, anew at each start.
  for tries in 1 2 3; do
    out ph2 systemctl restart stalwart
    # It needs a few seconds before it answers.
    out ph2 curl -s --retry 30 --retry-delay 1 --retry-connrefused -o /dev/null http://127.0.0.1:8080/ || fail "Stalwart did not start again"
    report=$(out ph2 posthold check) || fail "check after restarting Stalwart:"$'\n'"$report"
    [ "$(smtp_cert ph2 -noservername)" = "$(smtp_cert ph2 '-servername mail.example.test')" ] || fail "a sender without SNI got another certificate"
  done

  say "ph2: ownership survived restore, removing a TXT preserves SPF"
  local txt
  txt=$(out ph2 knotc zone-read example.test example.test. TXT)
  [[ $txt == *posthold-bed-verify* && $txt == *v=spf1* ]] || fail "shared TXT before removal"
  # All record tables are test fixtures. The restored TOML may contain later sections.
  out ph2 awk '/^\[/{drop=($0=="[[record]]")} !drop' /etc/posthold/posthold.toml | run ph2 tee /tmp/without-records >/dev/null
  out ph2 cp /tmp/without-records /etc/posthold/posthold.toml
  if report=$(out ph2 posthold check); then fail "check missed pending withdrawal"; fi
  grep -q '^FAIL dns: .*custom record awaiting removal' <<<"$report" || fail "expected a pending withdrawal"
  out ph2 posthold apply || fail "withdraw restored TXT"
  txt=$(out ph2 knotc zone-read example.test example.test. TXT)
  [[ $txt != *posthold-bed-verify* && $txt == *v=spf1* ]] || fail "shared TXT after removal"
  out ph2 knotc zone-read example.test external.example.test. TXT | grep -Eq '[[:space:]]900[[:space:]]+TXT.*external' || fail "pre-existing value or TTL changed"
  out ph2 posthold check || fail "check after removing restored TXT"

  # Last: it adds a domain fakenet doesn't delegate.
  say "ph2: migrate from Mail-in-a-Box"
  migrate ph2

  say "passed"
}

case ${1:-} in
  up) up ;;
  test) test_all ;;
  server) shift; server "$@" ;;
  migrate) shift; migrate "$@" ;;
  exec) shift; run "$@" ;;
  down) down ;;
  *) sed -n '2,9p' "$0"; exit 2 ;;
esac
