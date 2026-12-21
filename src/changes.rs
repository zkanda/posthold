//! Changes and outstanding work, delivered as each operation completes.
//! Reporting is independent of the order in which the phases run.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Component {
    System,
    Firewall,
    Knot,
    Stalwart,
    Web,
}

impl Component {
    fn label(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Firewall => "firewall",
            Self::Knot => "knot",
            Self::Stalwart => "stalwart",
            Self::Web => "web",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Progress {
    Changed,
    Pending,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub component: Component,
    pub progress: Progress,
    pub message: String,
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.component.label(), self.message)
    }
}

#[derive(Default)]
pub struct ApplyReport {
    pub events: Vec<Event>,
    echo: bool,
}

impl ApplyReport {
    pub fn echoing() -> Self {
        Self { echo: true, ..Self::default() }
    }

    pub fn changed(&mut self, component: Component, message: String) {
        self.record(Event { component, progress: Progress::Changed, message })
    }

    pub fn pending(&mut self, component: Component, message: String) {
        self.record(Event { component, progress: Progress::Pending, message })
    }

    fn record(&mut self, event: Event) {
        if self.echo {
            println!("{event}");
        }
        self.events.push(event);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Summary {
    pub changed: usize,
    pub pending: usize,
}

impl ApplyReport {
    pub fn summary(&self) -> Summary {
        let pending = self.events.iter().filter(|e| e.progress == Progress::Pending).count();
        Summary { changed: self.events.len() - pending, pending }
    }
}
