//! Mailboxes and messages of one account, over JMAP Mail (RFC 8621): what
//! `migrate` fills and what the nightly report sends from.
//! An answer that leaves something out is an error, never an empty mailbox.
use super::*;
use serde::Serializer;

macro_rules! ids {
    ($($(#[$doc:meta])* $name:ident),* $(,)?) => {$(
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(try_from = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = String;

            fn try_from(id: String) -> Result<Self> {
                if id.is_empty() { Err(concat!("empty ", stringify!($name)).into()) } else { Ok($name(id)) }
            }
        }
    )*};
}

ids!(
    MailboxId,
    /// A message in an account.
    EmailId,
    /// An address an account sends from.
    IdentityId,
    /// Uploaded bytes, not yet a message.
    BlobId,
);

/// What a mailbox is for. Its name is the user's to choose.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Inbox,
    Sent,
    Drafts,
    Trash,
    Junk,
    Archive,
    /// One Posthold has no use for.
    #[serde(other, skip_serializing)]
    Other,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Mailbox {
    pub id: MailboxId,
    pub name: String,
    pub role: Option<Role>,
    pub parent_id: Option<MailboxId>,
}

/// What identifies a message an account already holds.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StoredMessage {
    id: EmailId,
    /// Without angle brackets; none if the message has no such header.
    pub message_id: Option<Vec<String>>,
    /// UTC, RFC 3339.
    pub received_at: String,
    pub size: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub enum Keyword {
    #[serde(rename = "$seen")]
    Seen,
    #[serde(rename = "$flagged")]
    Flagged,
    #[serde(rename = "$answered")]
    Answered,
    #[serde(rename = "$draft")]
    Draft,
}

/// An uploaded message, as `Email/import` files it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct NewMessage {
    #[serde(rename = "blobId")]
    pub blob: BlobId,
    #[serde(rename = "mailboxIds", serialize_with = "only")]
    pub mailbox: MailboxId,
    #[serde(serialize_with = "set")]
    pub keywords: BTreeSet<Keyword>,
    /// UTC, RFC 3339. Without it, the time of the import.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub received_at: Option<String>,
}

/// JMAP writes a set as an object with `true` for each member.
fn set<S: Serializer>(members: &BTreeSet<Keyword>, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_map(members.iter().map(|m| (m, true)))
}

fn only<S: Serializer>(member: &MailboxId, s: S) -> std::result::Result<S::Ok, S::Error> {
    s.collect_map([(member, true)])
}

/// One account's mail.
pub struct Mail<'a> {
    stalwart: &'a Stalwart,
    account: String,
}

impl Stalwart {
    pub fn mail(&self, account: Id<Account>) -> Mail<'_> {
        Mail { stalwart: self, account: account.to_string() }
    }
}

impl Mail<'_> {
    pub fn mailboxes(&self) -> Result<Vec<Mailbox>> {
        whole_tree(self.ask("Mailbox/get", json!({ "properties": ["id", "name", "role", "parentId"] }))?)
    }

    pub fn create_mailbox(&self, name: &str, parent: Option<&MailboxId>, role: Option<Role>) -> Result<MailboxId> {
        let mut mailbox = json!({ "name": name, "parentId": parent });
        if let Some(role) = role {
            mailbox["role"] = serde_json::to_value(role).map_err(|e| e.to_string())?;
        }
        self.create("Mailbox/set", mailbox)
    }

    /// Every message in `mailbox`, read a page at a time.
    pub fn messages(&self, mailbox: &MailboxId) -> Result<Vec<StoredMessage>> {
        const PAGE: usize = 500;
        let mut out = Vec::new();
        let mut position = 0;
        loop {
            let query = json!({ "filter": { "inMailbox": mailbox }, "position": position, "limit": PAGE });
            let page: Page = self.ask("Email/query", query)?;
            if page.ids.is_empty() {
                return Ok(out);
            }
            let get = json!({ "ids": page.ids, "properties": ["id", "messageId", "receivedAt", "size"] });
            out.extend(all_of(&page.ids, self.ask("Email/get", get)?)?);
            // The server names its own limit when that is the smaller one.
            if page.ids.len() < page.limit.map_or(PAGE, |l| l.min(PAGE)) {
                return Ok(out);
            }
            position += page.ids.len();
        }
    }

    pub fn upload(&self, message: &[u8]) -> Result<BlobId> {
        self.stalwart.upload(&self.account, "message/rfc822", message)?.try_into()
    }

    /// Files uploaded messages. Each one's own outcome, in order: one refused
    /// message doesn't hold up the others.
    pub fn import(&self, messages: &[NewMessage]) -> Result<Vec<Result<EmailId>>> {
        let key = |i: usize| format!("m{i}");
        let emails: BTreeMap<String, &NewMessage> = messages.iter().enumerate().map(|(i, m)| (key(i), m)).collect();
        let mut answer: Created<EmailId> = self.ask("Email/import", json!({ "emails": emails }))?;
        Ok((0..messages.len()).map(|i| answer.take("Email/import", &key(i))).collect())
    }

    /// The identity that sends as `email`, created under `name` if there is none.
    pub fn identity(&self, name: &str, email: &str) -> Result<IdentityId> {
        let have: Listed<Identity> = self.ask("Identity/get", json!({ "properties": ["id", "email"] }))?;
        match have.list.into_iter().find(|i| i.email.eq_ignore_ascii_case(email)) {
            Some(identity) => Ok(identity.id),
            None => self.create("Identity/set", json!({ "name": name, "email": email })),
        }
    }

    /// Sends a message the account holds.
    pub fn submit(&self, identity: &IdentityId, message: &EmailId, from: &str, to: &str) -> Result<()> {
        let submission = json!({
            "identityId": identity,
            "emailId": message,
            "envelope": { "mailFrom": { "email": from }, "rcptTo": [{ "email": to }] },
        });
        self.create::<SubmissionId>("EmailSubmission/set", submission).map(|_| ())
    }

    fn create<I: DeserializeOwned>(&self, method: &str, object: Value) -> Result<I> {
        self.ask::<Created<I>>(method, json!({ "create": { "n": object } }))?.take(method, "n")
    }

    /// One method call on this account.
    fn ask<T: DeserializeOwned>(&self, method: &str, mut arguments: Value) -> Result<T> {
        arguments["accountId"] = json!(self.account);
        let answer = self.stalwart.call(json!([[method, arguments, "0"]]))?.pop().ok_or_else(|| format!("{method}: no answer"))?;
        serde_json::from_value(answer).map_err(|e| format!("{method}: {e}"))
    }
}

ids!(SubmissionId);

#[derive(Deserialize)]
struct Identity {
    id: IdentityId,
    email: String,
}

/// A `/get` answer.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Listed<T> {
    list: Vec<T>,
    not_found: Option<Vec<String>>,
}

/// An `Email/query` answer.
#[derive(Deserialize)]
struct Page {
    ids: Vec<EmailId>,
    limit: Option<usize>,
}

/// What a `/set` or `Email/import` answer says about the objects to create.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Created<I> {
    created: Option<BTreeMap<String, Made<I>>>,
    not_created: Option<BTreeMap<String, Refusal>>,
}

#[derive(Deserialize)]
struct Made<I> {
    id: I,
}

#[derive(Deserialize)]
struct Refusal {
    #[serde(rename = "type")]
    kind: String,
    description: Option<String>,
    #[serde(flatten)]
    more: serde_json::Map<String, Value>,
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.kind)?;
        if let Some(description) = &self.description {
            write!(f, ": {description}")?;
        }
        if !self.more.is_empty() {
            write!(f, " {}", Value::Object(self.more.clone()))?;
        }
        Ok(())
    }
}

impl<I> Created<I> {
    /// The id of the object sent as `key`. One the answer does not confirm
    /// was not made, whether or not it says why.
    fn take(&mut self, method: &str, key: &str) -> Result<I> {
        if let Some(refusal) = self.not_created.as_mut().and_then(|n| n.remove(key)) {
            return Err(format!("{method} refused: {refusal}"));
        }
        let made = self.created.as_mut().and_then(|c| c.remove(key));
        made.map(|m| m.id).ok_or_else(|| format!("{method}: the answer does not confirm it"))
    }
}

/// The mailboxes, if each is listed once and under a parent that is listed
/// too, so that every one has a path.
fn whole_tree(answer: Listed<Mailbox>) -> Result<Vec<Mailbox>> {
    let list = answer.list;
    let by_id: BTreeMap<&MailboxId, &Mailbox> = list.iter().map(|m| (&m.id, m)).collect();
    if by_id.len() != list.len() {
        return Err("Mailbox/get: a mailbox is listed twice".into());
    }
    for mailbox in &list {
        let mut at = mailbox;
        let mut depth = 0;
        while let Some(parent) = &at.parent_id {
            at = by_id.get(parent).copied().ok_or_else(|| format!("Mailbox/get: {:?} is in a mailbox that is not listed", at.name))?;
            depth += 1;
            if depth > list.len() {
                return Err(format!("Mailbox/get: {:?} is inside itself", mailbox.name));
            }
        }
    }
    Ok(list)
}

/// The messages `ids` name. One deleted since the query is left out; one the
/// answer says nothing about is an error.
fn all_of(ids: &[EmailId], answer: Listed<StoredMessage>) -> Result<Vec<StoredMessage>> {
    let mut open: BTreeSet<&str> = ids.iter().map(|id| id.0.as_str()).collect();
    for message in &answer.list {
        if !open.remove(message.id.0.as_str()) {
            return Err(format!("Email/get: {} was not asked for, or is listed twice", message.id.0));
        }
    }
    for gone in answer.not_found.iter().flatten() {
        open.remove(gone.as_str());
    }
    match open.first() {
        Some(id) => Err(format!("Email/get: nothing about {id}")),
        None => Ok(answer.list),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read<T: DeserializeOwned>(answer: Value) -> T {
        serde_json::from_value(answer).unwrap()
    }

    #[test]
    fn mailboxes_are_a_whole_tree_or_an_error() {
        let tree = |list: Value| whole_tree(read(json!({ "accountId": "b", "state": "s", "list": list, "notFound": [] })));
        let inbox = json!({ "id": "a", "name": "Inbox", "role": "inbox", "parentId": null });
        let got = tree(json!([
            { "id": "c", "name": "2026", "role": null, "parentId": "d" },
            inbox,
            { "id": "d", "name": "Notes", "role": "memos", "parentId": null },
        ]))
        .unwrap();
        assert_eq!(got.iter().map(|m| m.role).collect::<Vec<_>>(), [None, Some(Role::Inbox), Some(Role::Other)]);

        assert!(tree(json!([inbox, inbox])).is_err());
        assert!(tree(json!([{ "id": "c", "name": "x", "role": null, "parentId": "z" }])).is_err());
        let circle = json!([
            { "id": "c", "name": "x", "role": null, "parentId": "d" },
            { "id": "d", "name": "y", "role": null, "parentId": "c" },
        ]);
        assert!(tree(circle).is_err());
        for partial in [json!({}), json!({ "list": [{ "name": "x" }] }), json!({ "list": [{ "id": "", "name": "x" }] })] {
            assert!(serde_json::from_value::<Listed<Mailbox>>(partial).is_err());
        }
    }

    #[test]
    fn a_message_page_accounts_for_every_id() {
        let page: Page = read(json!({ "accountId": "b", "queryState": "s", "position": 0, "ids": ["m", "n"] }));
        let message = |id: &str| json!({ "id": id, "messageId": ["x@host"], "receivedAt": "2026-12-05T01:38:10Z", "size": 13 });
        let get = |list: Value, gone: Value| all_of(&page.ids, read(json!({ "list": list, "notFound": gone })));
        assert_eq!(get(json!([message("n"), message("m")]), json!([])).unwrap().len(), 2);
        // Deleted between the two calls.
        assert_eq!(get(json!([message("m")]), json!(["n"])).unwrap().len(), 1);
        assert!(get(json!([message("m")]), json!([])).is_err());
        assert!(get(json!([message("m"), message("m")]), json!(["n"])).is_err());
        assert!(get(json!([message("m"), message("n"), message("o")]), json!([])).is_err());
        assert!(serde_json::from_value::<StoredMessage>(json!({ "id": "m", "messageId": null })).is_err());
    }

    #[test]
    fn a_new_message_goes_to_one_mailbox() {
        let message = NewMessage {
            blob: BlobId("blob".into()),
            mailbox: MailboxId("a".into()),
            keywords: [Keyword::Flagged, Keyword::Seen].into(),
            received_at: Some("2026-12-05T01:38:10Z".into()),
        };
        assert_eq!(
            serde_json::to_value(&message).unwrap(),
            json!({
                "blobId": "blob",
                "mailboxIds": { "a": true },
                "keywords": { "$seen": true, "$flagged": true },
                "receivedAt": "2026-12-05T01:38:10Z"
            })
        );
        let now = serde_json::to_value(NewMessage { received_at: None, ..message }).unwrap();
        assert!(now.get("receivedAt").is_none());
    }

    #[test]
    fn each_object_is_confirmed_by_itself() {
        let mut answer: Created<EmailId> = read(json!({
            "accountId": "b",
            "newState": "s",
            "created": { "m0": { "id": "e", "blobId": "blob", "threadId": "t", "size": 13 } },
            "notCreated": { "m1": { "type": "invalidEmail", "description": "Failed to parse" }, "m2": { "type": "overQuota", "properties": ["x"] } }
        }));
        assert_eq!(answer.take("Email/import", "m0"), Ok(EmailId("e".into())));
        assert_eq!(answer.take("Email/import", "m1").unwrap_err(), "Email/import refused: invalidEmail: Failed to parse");
        assert_eq!(answer.take("Email/import", "m2").unwrap_err(), r#"Email/import refused: overQuota {"properties":["x"]}"#);
        assert!(answer.take("Email/import", "m3").is_err());

        let mut silent: Created<EmailId> = read(json!({ "accountId": "b", "created": null }));
        assert!(silent.take("Email/import", "m0").is_err());
        assert!(serde_json::from_value::<Created<EmailId>>(json!({ "created": { "m0": {} } })).is_err());
    }
}
