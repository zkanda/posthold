//! `check`'s results, typed: what the CLI prints, the nightly report mails
//! and the panel shows are the same values.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    Ok,
    Fail,
    Warn,
    Wait,
    Info,
}

impl Level {
    /// The four-character label `check` prints.
    pub fn label(self) -> &'static str {
        match self {
            Level::Ok => "ok  ",
            Level::Fail => "FAIL",
            Level::Warn => "warn",
            Level::Wait => "wait",
            Level::Info => "info",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub level: Level,
    /// What the line is about: `dns`, `web`, `backup`, or a domain.
    pub component: String,
    pub message: String,
    /// Website certificate this finding describes. Older saved reports lack the link.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certificate: Option<crate::config::Fqdn>,
    /// What a problem means, in plain words, for the panel. Only on a
    /// finding that is not `ok`, and only where `message` alone is not enough.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<Help>,
}

/// A problem explained for someone who did not write the check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Help {
    /// One line: what is wrong.
    pub title: String,
    /// Why it matters, or what happens next.
    pub detail: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fix: Option<Fix>,
}

/// What the admin can do about a problem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum Fix {
    /// A command to run on the server, as root.
    Run { command: String },
    /// A page elsewhere, such as a blocklist's removal form.
    Open { url: String },
}

impl Fix {
    pub fn run(command: impl Into<String>) -> Fix {
        Fix::Run { command: command.into() }
    }
}

/// A DS record to hand to a domain's registrar: it turns on DNSSEC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ds {
    pub domain: String,
    pub record: String,
}

/// An RRset Posthold or Stalwart keeps, as Knot serves it: the DNS page's
/// "Managed for you". `values` is empty when Knot does not serve it yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Managed {
    pub zone: String,
    pub name: String,
    pub rtype: String,
    pub values: Vec<String>,
    pub by: Keeper,
}

/// Who writes a managed record.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Keeper {
    Posthold,
    Stalwart,
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}: {}", self.level.label(), self.component, self.message)
    }
}

/// One run of `check`. `error` is set when it stopped early, such as when
/// Stalwart did not answer; the findings up to then are kept.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub findings: Vec<Finding>,
    pub error: Option<String>,
    /// The DS record of each signed domain, also among `findings` as `info`.
    #[serde(default)]
    pub registrar: Vec<Ds>,
    /// The records Posthold and Stalwart keep, per zone.
    #[serde(default)]
    pub managed: Vec<Managed>,
    /// Print each finding as it is added, for the CLI.
    #[serde(skip)]
    echo: bool,
}

impl Report {
    /// A report that prints each finding as `check` finds it.
    pub fn echoing() -> Report {
        Report { echo: true, ..Default::default() }
    }

    pub fn push(&mut self, level: Level, component: impl Into<String>, message: impl Into<String>) -> Added<'_> {
        let finding = Finding { level, component: component.into(), message: message.into(), certificate: None, help: None };
        if self.echo {
            println!("{finding}");
        }
        self.findings.push(finding);
        Added(self.findings.last_mut().expect("just pushed"))
    }

    /// `ok` when the check passed, `FAIL` when it did not.
    pub fn check(&mut self, ok: bool, component: impl Into<String>, message: impl Into<String>) -> Added<'_> {
        self.push(if ok { Level::Ok } else { Level::Fail }, component, message)
    }

    /// A domain's DS record: an `info` line, and the panel's registrar box.
    pub fn ds(&mut self, domain: &str, record: &str) {
        self.push(Level::Info, domain, format!("DS for the registrar: {record}"));
        self.registrar.push(Ds { domain: domain.into(), record: record.into() });
    }

    pub fn fails(&self) -> usize {
        self.findings.iter().filter(|f| f.level == Level::Fail).count()
    }

    /// What needs the admin: failures and warnings.
    pub fn problems(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| matches!(f.level, Level::Fail | Level::Warn))
    }
}

/// The finding just added, to explain it should it not be `ok`.
pub struct Added<'a>(&'a mut Finding);

impl Added<'_> {
    pub fn certificate(self, domain: &crate::config::Fqdn) -> Self {
        self.0.certificate = Some(domain.clone());
        self
    }

    /// Explains the finding unless it passed: a passing check needs no help.
    pub fn help(self, title: impl Into<String>, detail: impl Into<String>) -> Self {
        if self.0.level != Level::Ok {
            self.0.help = Some(Help { title: title.into(), detail: detail.into(), fix: None });
        }
        self
    }

    /// What to do about it; only with [`Added::help`] first.
    pub fn fix(self, fix: Fix) -> Self {
        if let Some(help) = &mut self.0.help {
            help.fix = Some(fix);
        }
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_as_check_always_has() {
        let f =
            Finding { level: Level::Ok, component: "dns".into(), message: "example.org NS served".into(), certificate: None, help: None };
        assert_eq!(f.to_string(), "ok   dns: example.org NS served");
        let mut r = Report::default();
        r.check(false, "web", "nginx running");
        r.push(Level::Warn, "backup", "no off-site copy");
        r.ds("example.org", "1 13 2 AB");
        assert_eq!(r.fails(), 1);
        assert_eq!(r.problems().count(), 2);
        assert_eq!(r.findings[2].to_string(), "info example.org: DS for the registrar: 1 13 2 AB");
        assert_eq!(r.registrar, [Ds { domain: "example.org".into(), record: "1 13 2 AB".into() }]);
    }

    #[test]
    fn help_only_on_problems() {
        let mut r = Report::default();
        r.check(true, "web", "nginx running").help("Websites are down", "…").fix(Fix::run("posthold apply"));
        r.check(false, "web", "nginx running").help("Websites are down", "…").fix(Fix::run("posthold apply"));
        assert_eq!(r.findings[0].help, None);
        assert_eq!(r.findings[1].help.as_ref().and_then(|h| h.fix.clone()), Some(Fix::run("posthold apply")));
    }

    #[test]
    fn reads_a_status_saved_before_help() {
        let old = r#"{"findings":[{"level":"fail","component":"web","message":"x"}],"error":null}"#;
        let r: Report = serde_json::from_str(old).unwrap();
        assert_eq!(r.findings[0].help, None);
        assert!(r.registrar.is_empty());
    }
}
