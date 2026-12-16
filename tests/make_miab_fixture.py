#!/usr/bin/env python3
"""Builds a synthetic Mail-in-a-Box STORAGE_ROOT (/home/user-data) for migration tests.

Layout and SQL schema follow mail-in-a-box/mailinabox (setup/mail-users.sh,
setup/mail-dovecot.sh, setup/dkim.sh, setup/nextcloud.sh).
Usage: make_miab_fixture.py <out-dir> [messages-per-user]
"""
import os, random, sqlite3, subprocess, sys, time
from email.utils import formatdate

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
os.makedirs(f"{out}/dns", exist_ok=True)
with open(f"{out}/dns/custom.yaml", "w") as f:
    f.write("www.example.test: 198.51.100.7\nexample.test:\n  TXT: google-site-verification=abc123\n")

# Nextcloud (owncloud.db): one address book and one calendar for alice.
os.makedirs(f"{out}/owncloud", exist_ok=True)
oc = sqlite3.connect(f"{out}/owncloud/owncloud.db")
oc.executescript("""
CREATE TABLE oc_addressbooks (id INTEGER PRIMARY KEY, principaluri TEXT, displayname TEXT, uri TEXT);
CREATE TABLE oc_cards (id INTEGER PRIMARY KEY, addressbookid INTEGER, carddata BLOB, uri TEXT);
CREATE TABLE oc_calendars (id INTEGER PRIMARY KEY, principaluri TEXT, displayname TEXT, uri TEXT);
CREATE TABLE oc_calendarobjects (id INTEGER PRIMARY KEY, calendarid INTEGER, calendardata BLOB, uri TEXT);
""")
oc.execute("INSERT INTO oc_addressbooks VALUES (1, 'principals/users/alice@example.test', 'Contacts', 'contacts')")
for i in range(5):
    oc.execute("INSERT INTO oc_cards (addressbookid, carddata, uri) VALUES (1, ?, ?)",
               (f"BEGIN:VCARD\r\nVERSION:3.0\r\nUID:card-{i}\r\nFN:Friend {i}\r\nEMAIL:friend{i}@elsewhere.example\r\nEND:VCARD\r\n", f"card-{i}.vcf"))
oc.execute("INSERT INTO oc_calendars VALUES (1, 'principals/users/alice@example.test', 'Personal', 'personal')")
for i in range(3):
    oc.execute("INSERT INTO oc_calendarobjects (calendarid, calendardata, uri) VALUES (1, ?, ?)",
               (f"BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//fixture//EN\r\nBEGIN:VEVENT\r\nUID:event-{i}\r\nDTSTAMP:20261201T090000Z\r\nDTSTART:2027010{i+1}T090000Z\r\nDTEND:2027010{i+1}T100000Z\r\nSUMMARY:Event {i}\r\nEND:VEVENT\r\nEND:VCALENDAR\r\n", f"event-{i}.ics"))
oc.commit()

os.makedirs(f"{out}/backup", exist_ok=True)
with open(f"{out}/backup/secret_key.txt", "w") as f:
    f.write(os.urandom(48).hex() + "\n")
print(f"fixture written to {out}: {len(users)} users, {per_user} messages each")
