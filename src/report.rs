//! `posthold report`, nightly: runs the checks and mails `admin_email`
//! when their problems (`FAIL` and `warn` findings, or why `check` stopped) differ from the last
//! report mailed, including an all-clear once they are gone. Unchanged days
//! send nothing, as with Mail-in-a-Box's status mail.
//!
//! The mail goes through Stalwart as Posthold's administrator, over JMAP, so
//! it is DKIM-signed like any other mail from this server.

use crate::{apply, config::Config, findings::Report, panel, paths, stalwart::Stalwart, system};
use serde_json::{Value, json};

pub type Result<T> = std::result::Result<T, String>;

pub fn run(cfg: &Config) -> Result<()> {
    let report = apply::check_report(cfg, Report::default());
    let found = problems(&report);
    // The panel's status page shows the night's check until someone runs a newer one.
    if let Err(e) = panel::save_status(report, panel::By::Nightly) {
        println!("report: status page not updated: {e}");
    }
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
            format!(
                "`posthold check` on {host} found:\n\n{}\n\nRun `posthold check` on the server for the full report.\n",
                found.join("\n")
            ),
        )
    };
    send(cfg, &subject, &body)?;
    // Only after the mail is accepted: a failed send is tried again the next night.
    system::write_file(paths::REPORT_STATE, &state, 0o600, system::ROOT)?;
    println!("report: mailed {} to {}", subject, cfg.admin_email);
    Ok(())
}

/// What needs the admin, as `check` prints it: failures and warnings, and
/// why the checks stopped, if they did.
fn problems(report: &Report) -> Vec<String> {
    report.problems().map(ToString::to_string).chain(report.error.iter().map(|e| format!("error: {e}"))).collect()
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
            let created =
                s.call(json!([["Identity/set", {"accountId": account, "create": {"p": {"name": "Posthold", "email": from}}}, "0"]]))?;
            created[0]["created"]["p"]["id"].as_str().ok_or_else(|| format!("Identity/set: {}", created[0]["notCreated"]))?.to_string()
        }
    };
    let mailboxes = s.call(json!([["Mailbox/get", {"accountId": account, "properties": ["role"]}, "0"]]))?;
    let sent = find(&mailboxes[0]["list"], |m| m["role"] == "sent")
        .and_then(|m| m["id"].as_str())
        .ok_or("the administrator's account has no Sent mailbox")?
        .to_string();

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
    let email =
        imported[0]["created"]["m"]["id"].as_str().ok_or_else(|| format!("Email/import: {}", imported[0]["notCreated"]))?.to_string();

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

    use crate::findings::Level;

    fn report(days: &str, backup: Level) -> Report {
        let mut r = Report::default();
        r.check(true, "dns", "example.org NS served");
        r.check(false, "web", format!("example.org: certificate for example.org, {days} days left; renewal is failing"));
        r.push(Level::Wait, "web", "other.org: the certificate waits");
        r.push(backup, "backup", "no off-site copy; run `posthold backup setup`");
        r.push(Level::Info, "example.org", "DS for the registrar: 1 13 2 AB");
        r
    }

    #[test]
    fn problems_are_failures_warnings_and_why_check_stopped() {
        let p = problems(&report("3", Level::Warn));
        assert_eq!(
            p,
            [
                "FAIL web: example.org: certificate for example.org, 3 days left; renewal is failing",
                "warn backup: no off-site copy; run `posthold backup setup`"
            ]
        );
        let mut stopped = Report::default();
        stopped.error = Some("JMAP request failed: connection refused".into());
        assert_eq!(problems(&stopped), ["error: JMAP request failed: connection refused"]);
        assert!(problems(&Report::default()).is_empty());
    }

    #[test]
    fn numbers_do_not_count_as_a_change() {
        let a = fingerprint(&problems(&report("3", Level::Warn)));
        assert_eq!(a, fingerprint(&problems(&report("2", Level::Warn))));
        assert_ne!(a, fingerprint(&problems(&report("3", Level::Fail))));
        assert_eq!(fingerprint(&[]), "");
    }
}
