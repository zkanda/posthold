#!/usr/bin/env python3
"""Builds a synthetic Mail-in-a-Box STORAGE_ROOT (/home/user-data) for migration tests.

Layout and SQL schema follow mail-in-a-box/mailinabox (setup/mail-users.sh,
setup/mail-dovecot.sh, setup/dkim.sh, setup/nextcloud.sh).
Usage: make_miab_fixture.py <out-dir> [messages-per-user]
       make_miab_fixture.py --later <out-dir>   adds what reached the old server after a first copy:
                                                one message and one event for alice
"""
import os, random, sqlite3, subprocess, sys, time
from email.utils import formatdate

def event(uid, summary, extra=""):
    return (f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//fixture//EN\r\nBEGIN:VEVENT\r\nUID:{uid}\r\nDTSTAMP:20261201T090000Z\r\n"
            f"DTSTART:20990102T090000Z\r\nDTEND:20990102T100000Z\r\nSUMMARY:{summary}\r\n{extra}END:VEVENT\r\nEND:VCALENDAR\r\n")

def add_event(db, calendar, uri, data, deleted_at=None, kind=0):
    db.execute("INSERT INTO oc_calendarobjects (calendarid, calendardata, uri, deleted_at, calendartype) VALUES (?,?,?,?,?)",
               (calendar, data, uri, deleted_at, kind))

if sys.argv[1] == "--later":
    out = sys.argv[2]
    with open(f"{out}/mail/mailboxes/example.test/alice/new/{int(time.time())}.M999P1.box", "w") as f:
        f.write("From: late@elsewhere.example\r\nTo: alice@example.test\r\nSubject: late\r\nMessage-ID: <late@fixture>\r\n\r\nlate\r\n")
    oc = sqlite3.connect(f"{out}/owncloud/owncloud.db")
    add_event(oc, 1, "late.ics", event("late", "Late"))
    oc.commit()
    sys.exit()

out = sys.argv[1]
per_user = int(sys.argv[2]) if len(sys.argv) > 2 else 50
random.seed(7)

def sha512_crypt(pw):
    return subprocess.check_output(["openssl", "passwd", "-6", pw], text=True).strip()

os.makedirs(f"{out}/mail", exist_ok=True)
db = sqlite3.connect(f"{out}/mail/users.sqlite")
db.executescript("""
CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL, extra, privileges TEXT NOT NULL DEFAULT '', quota TEXT NOT NULL DEFAULT '0');
CREATE TABLE aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE, destination TEXT NOT NULL, permitted_senders TEXT);
CREATE TABLE mfa (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, type TEXT NOT NULL, secret TEXT NOT NULL, mru_token TEXT, label TEXT, FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE);
CREATE TABLE auto_aliases (id INTEGER PRIMARY KEY AUTOINCREMENT, source TEXT NOT NULL UNIQUE, destination TEXT NOT NULL, permitted_senders TEXT);
""")
users = [
    ("alice@example.test", "alice-pass", "admin", "0"),
    ("bob@example.test", "bob-pass", "", "1G"),
    ("carol@example.org", "carol-pass", "", "0"),
]
for email, pw, priv, quota in users:
    db.execute("INSERT INTO users (email, password, privileges, quota) VALUES (?,?,?,?)",
               (email, "{SHA512-CRYPT}" + sha512_crypt(pw), priv, quota))
db.execute("INSERT INTO mfa (user_id, type, secret, label) VALUES (1, 'totp', 'JBSWY3DPEHPK3PXP', 'phone')")
for src, dst, senders in [
    ("info@example.test", "alice@example.test", None),
    ("team@example.test", "alice@example.test,bob@example.test", None),
    ("ext@example.test", "someone@elsewhere.example", None),
    ("@example.org", "carol@example.org", None),
    ("noreply@example.test", "", "alice@example.test"),
]:
    db.execute("INSERT INTO aliases (source, destination, permitted_senders) VALUES (?,?,?)", (src, dst, senders))
db.execute("INSERT INTO auto_aliases (source, destination) VALUES ('postmaster@example.test', 'alice@example.test')")
db.commit()

# Maildir++ as Dovecot stores it: mailboxes/<domain>/<user>/{cur,new,tmp}, folders as .Name
folders = ["", ".Sent", ".Drafts", ".Trash", ".Spam", ".Archive", ".Projects", ".Projects.2026"]
words = "invoice meeting lunch report draft offsite budget roadmap hiring launch".split()
for email, *_ in users:
    user, domain = email.split("@")
    base = f"{out}/mail/mailboxes/{domain}/{user}"
    for i in range(per_user):
        folder = folders[i % len(folders)]
        sub = "cur" if i % 3 else "new"
        d = f"{base}/{folder}/{sub}" if folder else f"{base}/{sub}"
        os.makedirs(d, exist_ok=True)
        ts = time.time() - random.randint(0, 3 * 365 * 86400)
        subj = f"{random.choice(words)} {i}"
        body = (f"From: Sender {i} <sender{i}@elsewhere.example>\r\nTo: {email}\r\n"
                f"Subject: {subj}\r\nDate: {formatdate(ts)}\r\nMessage-ID: <{user}.{i}@fixture>\r\n"
                f"Content-Type: text/plain; charset=utf-8\r\n\r\n" + ("Lorem ipsum. " * random.randint(5, 400)) + "\r\n")
        flags = "" if sub == "new" else ":2," + "".join(sorted(random.sample("FRS", random.randint(0, 3))))
        name = f"{int(ts)}.M{i}P1.box{flags}"
        with open(f"{d}/{name}", "w") as f:
            f.write(body)
        os.utime(f"{d}/{name}", (ts, ts))

os.makedirs(f"{out}/mail/dkim", exist_ok=True)
subprocess.check_call(["openssl", "genrsa", "-out", f"{out}/mail/dkim/mail.private", "2048"], stderr=subprocess.DEVNULL)
os.makedirs(f"{out}/ssl", exist_ok=True)
subprocess.check_call(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", f"{out}/ssl/ssl_private_key.pem", "-days", "90",
                       "-out", f"{out}/ssl/example.test-fixture.pem", "-subj", "/CN=example.test",
                       "-addext", "subjectAltName=" + ",".join("DNS:" + n + "example.test" for n in ("", "www.", "mta-sts.", "box.", "mta-sts.box."))],
                      stderr=subprocess.DEVNULL)
# As a real server has it: one certificate for the domain and the server, and setup's first one, by its file name.
open(f"{out}/ssl/box.example.test-selfsigned-20240131.pem", "w").close()
os.symlink("/home/user-data/ssl/example.test-fixture.pem", f"{out}/ssl/ssl_certificate.pem")
os.makedirs(f"{out}/dns", exist_ok=True)
with open(f"{out}/dns/custom.yaml", "w") as f:
    f.write("www.example.test: 198.51.100.7\nexample.test:\n  TXT: google-site-verification=abc123\n")

# Nextcloud (owncloud.db): two address books and two calendars for alice.
os.makedirs(f"{out}/owncloud", exist_ok=True)
oc = sqlite3.connect(f"{out}/owncloud/owncloud.db")
oc.executescript("""
CREATE TABLE oc_addressbooks (id INTEGER PRIMARY KEY, principaluri TEXT, displayname TEXT, uri TEXT);
CREATE TABLE oc_cards (id INTEGER PRIMARY KEY, addressbookid INTEGER, carddata BLOB, uri TEXT);
CREATE TABLE oc_calendars (id INTEGER PRIMARY KEY, principaluri TEXT, displayname TEXT, uri TEXT, deleted_at INTEGER);
CREATE TABLE oc_calendarobjects (id INTEGER PRIMARY KEY, calendarid INTEGER, calendardata BLOB, uri TEXT, deleted_at INTEGER, calendartype INTEGER NOT NULL DEFAULT 0);
""")
oc.execute("INSERT INTO oc_addressbooks VALUES (1, 'principals/users/alice@example.test', 'Contacts', 'contacts')")
for i in range(5):
    oc.execute("INSERT INTO oc_cards (addressbookid, carddata, uri) VALUES (1, ?, ?)",
               (f"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:card-{i}\r\nFN:Friend {i}\r\nEMAIL:friend{i}@elsewhere.example\r\nEND:VCARD\r\n", f"card-{i}.vcf"))
oc.execute("INSERT INTO oc_addressbooks VALUES (2, 'principals/users/alice@example.test', 'Clients', 'clients')")
oc.execute("INSERT INTO oc_cards (addressbookid, carddata, uri) VALUES (2, ?, 'card-0.vcf')",
           ("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:client-0\r\nFN:Client 0\r\nEND:VCARD\r\n",))
oc.execute("INSERT INTO oc_calendars VALUES (1, 'principals/users/alice@example.test', 'Personal', 'personal', NULL)")
oc.execute("INSERT INTO oc_calendars VALUES (2, 'principals/users/alice@example.test', 'Work & travel', 'work', NULL)")
for i in range(3):
    add_event(oc, 1, f"event-{i}.ics", event(f"event-{i}", f"Event {i}"))
# The same file name as one in the other calendar, and a guest, whom a migration must not invite again.
add_event(oc, 2, "event-0.ics", event("work-0", "Work 0", "ORGANIZER:mailto:alice@example.test\r\n"
          "ATTENDEE;PARTSTAT=ACCEPTED:mailto:alice@example.test\r\nATTENDEE;PARTSTAT=NEEDS-ACTION;RSVP=TRUE:mailto:guest@elsewhere.test\r\n"))
add_event(oc, 2, "trash.ics", event("trash", "In the trash"), deleted_at=1760000000)
# From a calendar subscribed to elsewhere, whose id is another table's.
add_event(oc, 2, "subscribed.ics", event("subscribed", "Subscribed"), kind=1)
oc.commit()

# A Sieve filter for alice, as Mail-in-a-Box's webmail leaves it.
os.makedirs(f"{out}/mail/sieve/example.test/alice", exist_ok=True)
with open(f"{out}/mail/sieve/example.test/alice/main.sieve", "w") as f:
    f.write('require "fileinto";\nif header :contains "subject" "invoice" { fileinto "Projects"; }\n')
os.symlink("/home/user-data/mail/sieve/example.test/alice/main.sieve", f"{out}/mail/sieve/example.test/alice.sieve")

os.makedirs(f"{out}/backup", exist_ok=True)
with open(f"{out}/backup/secret_key.txt", "w") as f:
    f.write(os.urandom(48).hex() + "\n")
print(f"fixture written to {out}: {len(users)} users, {per_user} messages each")
