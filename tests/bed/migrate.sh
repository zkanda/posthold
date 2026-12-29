#!/bin/bash
# Runs on a test server: migrates /root/miab, changes things here as a user
# would, then migrates /root/miab-later, the same data with one new message
# and one new event. Nothing changed here may come back.
set -u
dav=http://127.0.0.1:8080/dav
alice=alice@example.test
as=(-s -u "$alice:alice-pass")
fail() { echo "FAILED: migrate: $*" >&2; exit 1; }
want() { [ "$2" = "$3" ] || fail "$1: expected '$3', got '$2'"; }
get() { curl "${as[@]}" "$dav/$1" | tr -d '\r' | sed -n "s/^$2://p"; }
code() { curl "${as[@]}" -o /dev/null -w '%{http_code}' "$dav/$1"; }
jmap() { curl "${as[@]}" -H 'Content-Type: application/json' http://127.0.0.1:8080/jmap/ -d "{\"using\":[\"urn:ietf:params:jmap:core\",\"urn:ietf:params:jmap:mail\"],\"methodCalls\":[$1]}"; }
# ids <JMAP reply>: its "ids" list, one a line.
ids() { sed -n 's/.*"ids":\[\([^]]*\)\].*/\1/p' | tr -d '"' | tr ',' '\n'; }
message() { jmap "[\"Email/query\",{\"accountId\":\"$account\",\"filter\":{\"from\":\"$1\"}},\"0\"]" | ids; }
total() { jmap "[\"Email/query\",{\"accountId\":\"$account\"},\"0\"]" | ids | grep -c .; }
summary() { sed -n 's/^migrated: \(.* messages\) ([^)]*)\(.*\) in .*/\1\2/p'; }

first=$(posthold migrate /root/miab) || fail "first run: $first"
echo "$first"
want "first run" "$(echo "$first" | summary)" "3 users, 4 aliases, 48 messages, 6 contacts, 4 events"
echo "$first" | grep -q "^manual:  $alice: mail filters not migrated; .*alice/main.sieve" || fail "the filters aren't reported"
echo "$first" | grep -q HTTP && fail "something was refused"
# Senders that still have the old MX record reach this server, with a certificate that fits.
want "old name" "$(dig +short A box.example.test @127.0.0.1)" "$(dig +short A mail.example.test @127.0.0.1)"
want "old name, IPv6" "$(dig +short AAAA box.example.test @127.0.0.1)" "$(dig +short AAAA mail.example.test @127.0.0.1)"
echo QUIT | openssl s_client -connect 127.0.0.1:25 -starttls smtp -servername box.example.test -verify_hostname box.example.test 2>/dev/null |
  grep -q 'Verify return code: 0' || fail "no certificate for the old name"
# On port 443 the old name moves webmail, and turns away devices that still sync with
# Mail-in-a-Box. At the hostname Stalwart blocks an address for that very request.
old() { curl -sk -o /dev/null -w "$2" --resolve box.example.test:443:127.0.0.1 "https://box.example.test$1"; }
# Senders that still have the old MX record may deliver to it under the policy.
policy() { curl -s http://127.0.0.1:8080/.well-known/mta-sts.txt | tr -d '\r' | sed -n 's/^m[xo][de]*: *//p' | sort | xargs; }
want "MTA-STS policy" "$(policy)" "box.example.test enforce mail.example.test"
moved_id=$(dig +short TXT _mta-sts.example.test @127.0.0.1)
want "old webmail" "$(old /mail/ '%{redirect_url}')" "https://mail.example.test/webmail/"
want "old discovery" "$(old /.well-known/carddav '%{redirect_url}')" "https://mail.example.test/.well-known/carddav"
want "old address book" "$(old "/cloud/remote.php/carddav/addressbooks/$alice/contacts/" '%{http_code}')" 503
want "old control panel" "$(old /admin/dns/custom '%{http_code}')" 404
grep -ah 'security.scan-ban' /var/log/stalwart/* && fail "the old name's requests reached Stalwart"
echo "$first" | grep -q "^manual:  contacts and calendars: .*box.example.test" || fail "nothing says to set up contacts again"
account=$(curl "${as[@]}" http://127.0.0.1:8080/jmap/session | sed -n 's/.*"urn:ietf:params:jmap:mail":"\([^"]*\)".*/\1/p')
want "personal event" "$(get cal/$alice/default/event-0.ics SUMMARY)" "Event 0"
want "work event" "$(get cal/$alice/work/event-0.ics SUMMARY)" "Work 0"
want "client" "$(get card/$alice/clients/card-0.vcf FN)" "Client 0"
want "calendar in the trash" "$(code cal/$alice/work/trash.ics)" 404
want "subscribed calendar" "$(code cal/$alice/work/subscribed.ics)" 404
curl "${as[@]}" -X PROPFIND -H 'Depth: 1' "$dav/cal/$alice/" | grep -q 'Work &amp; travel' || fail "the work calendar lost its name"
want "messages" "$(total)" 16

# The user changes things here.
curl "${as[@]}" "$dav/cal/$alice/default/event-1.ics" | sed 's/^SUMMARY:.*/SUMMARY:Edited\r/' |
  curl "${as[@]}" -X PUT -H 'Content-Type: text/calendar' --data-binary @- "$dav/cal/$alice/default/event-1.ics"
curl "${as[@]}" "$dav/card/$alice/default/card-1.vcf" | sed 's/^FN:.*/FN:Edited\r/' |
  curl "${as[@]}" -X PUT -H 'Content-Type: text/vcard' --data-binary @- "$dav/card/$alice/default/card-1.vcf"
curl "${as[@]}" -X DELETE "$dav/cal/$alice/default/event-2.ics"
curl "${as[@]}" -X DELETE "$dav/card/$alice/default/card-2.vcf"
gone=$(message sender0@elsewhere.example)
[ -n "$gone" ] || fail "no message from sender0"
jmap "[\"Email/set\",{\"accountId\":\"$account\",\"destroy\":[\"$gone\"]},\"0\"]" | grep -q '"destroyed"' || fail "deleting a message"

second=$(posthold migrate /root/miab-later) || fail "second run: $second"
echo "$second"
want "second run" "$(echo "$second" | summary)" "0 users, 0 aliases, 1 messages, 0 contacts, 1 events"
want "edited event" "$(get cal/$alice/default/event-1.ics SUMMARY)" "Edited"
want "edited contact" "$(get card/$alice/default/card-1.vcf FN)" "Edited"
want "deleted event" "$(code cal/$alice/default/event-2.ics)" 404
want "deleted contact" "$(code card/$alice/default/card-2.vcf)" 404
want "deleted message" "$(message sender0@elsewhere.example)" ""
want "new event" "$(get cal/$alice/default/late.ics SUMMARY)" "Late"
want "messages" "$(total)" 16

third=$(posthold migrate /root/miab-later) || fail "third run: $third"
want "old name's records" "$(grep -c 'box.example.test' /etc/posthold/posthold.toml)" 2
want "third run" "$(echo "$third" | summary)" "0 users, 0 aliases, 0 messages, 0 contacts, 0 events"

# Without its records the old name leaves the policy, and the policy gets a new id.
sed -i 's/box\.example\.test/other.example.test/; s/^value = "'"$(dig +short A mail.example.test @127.0.0.1)"'"/value = "203.0.113.9"/; s/^value = "'"$(dig +short AAAA mail.example.test @127.0.0.1)"'"/value = "2001:db8::9"/' /etc/posthold/posthold.toml
applied=$(posthold apply) || fail "apply without the old name: $applied"
want "MTA-STS policy after" "$(policy)" "enforce mail.example.test"
[ "$(dig +short TXT _mta-sts.example.test @127.0.0.1)" != "$moved_id" ] || fail "the policy changed and its id did not"

# Gone, or never known here: refused before Stalwart sees it, so nobody is blocked. No name at all still reaches it.
# nginx finishes a reload just after apply returns; until then its old rules answer.
gone=
for _ in 1 2 3 4 5 6 7 8 9 10; do
  gone=$(old /cloud/remote.php/carddav/ '%{http_code}')
  [ "$gone" = 000 ] && break
  sleep 0.5
done
want "a name that is gone" "$gone" 000
curl -sk --resolve box.elsewhere.example:443:127.0.0.1 https://box.elsewhere.example/cloud/remote.php/carddav/ && fail "a name from elsewhere was answered"
want "a website's /cloud" "$(curl -sk -X PROPFIND -o /dev/null -w '%{http_code}' --resolve example.test:443:127.0.0.1 https://example.test/cloud/remote.php/carddav/)" 503
grep -ah 'security.scan-ban' /var/log/stalwart/* && fail "a refused name's requests reached Stalwart"
echo | openssl s_client -connect 127.0.0.1:443 -noservername 2>/dev/null | openssl x509 -noout -ext subjectAltName | grep -q 'example.test' || fail "no certificate without a name"

# The same request at the hostname blocks the address it comes from; `unblock` lifts it at once.
here=$(dig +short A mail.example.test @127.0.0.1)
mail() { curl -sk -o /dev/null -w '%{http_code}' --interface "$here" --resolve "mail.example.test:443:$here" "https://mail.example.test$1"; }
want "webmail" "$(mail /webmail/)" 200
mail "/cloud/remote.php/carddav/" >/dev/null
want "webmail from a blocked address" "$(mail /webmail/)" 000
unblocked=$(posthold unblock "$here") || fail "unblock: $unblocked"
want "unblock" "$unblocked" "unblock: removed $here"
want "webmail once unblocked" "$(mail /webmail/)" 200
posthold unblock nonsense 2>/dev/null && fail "unblock took nonsense"

# Stalwart logs each invitation it sends.
sleep 3
grep -ahE 'itip-message-sent.*alice@example.test' /var/log/stalwart/* && fail "the migration invited an event's guest"
echo "migrate: ok"
