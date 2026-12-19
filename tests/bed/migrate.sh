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
want "third run" "$(echo "$third" | summary)" "0 users, 0 aliases, 0 messages, 0 contacts, 0 events"

# Stalwart logs each invitation it sends.
sleep 3
grep -ahE 'itip-message-sent.*alice@example.test' /var/log/stalwart/* && fail "the migration invited an event's guest"
echo "migrate: ok"
