//! `posthold report`, nightly: runs `posthold check` and mails `admin_email`
//! when its problems (`FAIL`, `warn` and `error:` lines) differ from the last
//! report mailed, including an all-clear once they are gone. Unchanged days
//! send nothing, as with Mail-in-a-Box's status mail.
//!
//! The mail goes through Stalwart as Posthold's administrator, over JMAP, so
//! it is DKIM-signed like any other mail from this server.

use crate::{config::Config, paths, stalwart::Stalwart, system};
use serde_json::{Value, json};
use std::process::Command;

pub type Result<T> = std::result::Result<T, String>;

pub fn run(cfg: &Config) -> Result<()> {
    let exe = std::env::current_exe().map_err(|e| format!("cannot find the running binary: {e}"))?;
    let out = Command::new(exe).arg("check").output().map_err(|e| format!("posthold check: {e}"))?;
    let output = String::from_utf8_lossy(&out.stdout).to_string() + &String::from_utf8_lossy(&out.stderr);
    let found = problems(&output);
    let state = fingerprint(&found);
    let last = std::fs::read_to_string(paths::REPORT_STATE).unwrap_or_default();
    if state == last {
        println!("report: {} problem(s), unchanged since the last report; no mail", found.len());
        return Ok(());
    }
    let host = &cfg.hostname;
    let (subject, body) = if found.is_empty() {
        (format!("{host}: all checks pass again"), format!("Every check on {host} passes again.\n"))
    } else {
        (
            format!("{host}: {} problem(s)", found.len()),
            format!("`posthold check` on {host} found:\n\n{}\n\nRun `posthold check` on the server for the full report.\n", found.join("\n")),
        )
    };
    send(cfg, &subject, &body)?;
    // Only after the mail is accepted: a failed send is tried again the next night.
    system::write_file(paths::REPORT_STATE, &state, 0o600, system::ROOT)?;
    println!("report: mailed {} to {}", subject, cfg.admin_email);
    Ok(())
}

/// The lines that need the admin: failures, warnings and errors, but not the
/// closing count, which only repeats them.
fn problems(output: &str) -> Vec<String> {
    output
        .lines()
        .filter(|l| l.starts_with("FAIL") || l.starts_with("warn") || (l.starts_with("error:") && !l.ends_with("check(s) failed")))
        .map(str::to_string)
        .collect()
}

/// The problems with every number replaced, so "30 h old" becoming "31 h old"
/// is no change. Empty when there are none.
fn fingerprint(problems: &[String]) -> String {
    let mut out = String::new();
    for line in problems {
        let mut digits = false;
        for c in line.chars() {
            if c.is_ascii_digit() {
                if !digits {
                    out.push('#');
                }
                digits = true;
            } else {
                out.push(c);
                digits = false;
            }
        }
        out.push('\n');
    }
    out
}

/// Sends one plain-text mail from the administrator's account to `admin_email`:
/// stored in its Sent mailbox, then submitted.
fn send(cfg: &Config, subject: &str, body: &str) -> Result<()> {
    let s = Stalwart::local()?;
    let (account, from) = s.mail_account()?;
    let to = cfg.admin_email.to_string();

    let identities = s.call(json!([["Identity/get", {"accountId": account}, "0"]]))?;
    let identity = match find(&identities[0]["list"], |i| i["email"].as_str().is_some_and(|e| e.eq_ignore_ascii_case(&from))) {
        Some(i) => i["id"].as_str().unwrap_or_default().to_string(),
        None => {
            let created = s.call(json!([["Identity/set", {"accountId": account, "create": {"p": {"name": "Posthold", "email": from}}}, "0"]]))?;
            created[0]["created"]["p"]["id"].as_str().ok_or_else(|| format!("Identity/set: {}", created[0]["notCreated"]))?.to_string()
        }
    };
    let mailboxes = s.call(json!([["Mailbox/get", {"accountId": account, "properties": ["role"]}, "0"]]))?;
    let sent = find(&mailboxes[0]["list"], |m| m["role"] == "sent").and_then(|m| m["id"].as_str()).ok_or("the administrator's account has no Sent mailbox")?.to_string();

    let message = mail_builder::MessageBuilder::new()
        .from(("Posthold", from.as_str()))
        .to(to.as_str())
        .subject(subject)
        .text_body(body)
        .write_to_vec()
        .map_err(|e| e.to_string())?;
    let blob = s.upload(&account, "message/rfc822", &message)?;
    let mut mailbox_ids = serde_json::Map::new();
    mailbox_ids.insert(sent, Value::Bool(true));
    let imported = s.call(json!([["Email/import", {"accountId": account, "emails": {"m": {"blobId": blob, "mailboxIds": mailbox_ids, "keywords": {"$seen": true}}}}, "0"]]))?;
    let email = imported[0]["created"]["m"]["id"].as_str().ok_or_else(|| format!("Email/import: {}", imported[0]["notCreated"]))?.to_string();

    let submitted = s.call(json!([["EmailSubmission/set", {"accountId": account, "create": {"s": {
        "identityId": identity,
        "emailId": email,
        "envelope": {"mailFrom": {"email": from}, "rcptTo": [{"email": to}]},
    }}}, "0"]]))?;
    if submitted[0]["created"]["s"].is_object() { Ok(()) } else { Err(format!("EmailSubmission/set: {}", submitted[0]["notCreated"])) }
}

fn find(list: &Value, pred: impl Fn(&Value) -> bool) -> Option<&Value> {
    list.as_array()?.iter().find(|v| pred(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUTPUT: &str = "ok   dns: example.org NS served\n\
FAIL web: example.org: certificate for example.org, 3 days left; renewal is failing\n\
wait web: other.org: the certificate waits\n\
warn backup: no off-site copy; run `posthold backup setup`\n\
info example.org: DS for the registrar: 1 13 2 AB\n\
error: 1 check(s) failed\n";

    #[test]
    fn problems_are_fail_warn_and_errors_but_not_the_count() {
        let p = problems(OUTPUT);
        assert_eq!(p.len(), 2);
        assert!(p[0].starts_with("FAIL web") && p[1].starts_with("warn backup"));
        assert_eq!(problems("error: JMAP request failed: connection refused\n").len(), 1);
        assert!(problems("ok   all good\n").is_empty());
    }

    #[test]
    fn numbers_do_not_count_as_a_change() {
        let a = fingerprint(&problems(OUTPUT));
        let b = fingerprint(&problems(&OUTPUT.replace("3 days", "2 days")));
        assert_eq!(a, b);
        assert_ne!(a, fingerprint(&problems(&OUTPUT.replace("warn backup", "FAIL backup"))));
        assert_eq!(fingerprint(&[]), "");
    }
}
