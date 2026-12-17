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
    /// Print each finding as it is added, for the CLI.
    #[serde(skip)]
    echo: bool,
}

impl Report {
    /// A report that prints each finding as `check` finds it.
    pub fn echoing() -> Report {
        Report { echo: true, ..Default::default() }
    }

    pub fn push(&mut self, level: Level, component: impl Into<String>, message: impl Into<String>) {
        let finding = Finding { level, component: component.into(), message: message.into() };
        if self.echo {
            println!("{finding}");
        }
        self.findings.push(finding);
    }

    /// `ok` when the check passed, `FAIL` when it did not.
    pub fn check(&mut self, ok: bool, component: impl Into<String>, message: impl Into<String>) {
        self.push(if ok { Level::Ok } else { Level::Fail }, component, message);
    }

    pub fn fails(&self) -> usize {
        self.findings.iter().filter(|f| f.level == Level::Fail).count()
    }

    /// What needs the admin: failures and warnings.
    pub fn problems(&self) -> impl Iterator<Item = &Finding> {
        self.findings.iter().filter(|f| matches!(f.level, Level::Fail | Level::Warn))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prints_as_check_always_has() {
        let f = Finding { level: Level::Ok, component: "dns".into(), message: "example.org NS served".into() };
        assert_eq!(f.to_string(), "ok   dns: example.org NS served");
        let mut r = Report::default();
        r.check(false, "web", "posthold serve running");
        r.push(Level::Warn, "backup", "no off-site copy");
        r.push(Level::Info, "example.org", "DS for the registrar: 1 13 2 AB");
        assert_eq!(r.fails(), 1);
        assert_eq!(r.problems().count(), 2);
    }
}
