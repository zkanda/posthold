//! `posthold apply` and `posthold check`: reconcile the system with
//! `posthold.toml`, and report where it differs.
//!
//! Each thing Posthold keeps is a part, in its own file under `apply/` with
//! its apply and its check side by side: the server itself (`host`), Knot
//! (`zone`), Stalwart (`mail`), the records Stalwart publishes and the
//! `[[record]]` tables (`dns_records`), the websites (`sites`) and the
//! backups (`backups`). `apply` runs the parts in order and `check` checks
//! each; `install` runs some on their own, at different moments. Each part
//! only writes differences.

use crate::{
    acme, backup,
    config::{Config, Fqdn},
    dns::{self, Transport},
    findings::{Fix, Keeper, Level, Managed, Report},
    firewall::Ruleset,
    install,
    knot::{self, Knot, KnotConf, Rdata, Record, TsigKey},
    nginx::NginxConf,
    panel, paths, probe, release, s3,
    stalwart::{self, Stalwart},
    system, units, web,
};
use registry::schema::{
    enums::{AcmeChallengeType, DkimRotationStage, MtaIpStrategy, OAuthGrantType, OAuthScope},
    enums::{DnsRecordType, NetworkListenerProtocol, ServiceProtocol},
    structs::{
        AcmeProvider, Application, CertificateManagement, CertificateManagementProperties, DkimSignature, DnsManagement,
        DnsManagementProperties, DnsServer, Domain, MailingList, MtaConnectionIpHost, MtaConnectionStrategy, MtaRoute, NetworkListener,
        OAuthClient,
    },
};
use registry::types::{list::List, map::Map};
use serde_json::json;
use std::net::SocketAddr;

pub type Result<T> = std::result::Result<T, String>;

mod backups;
mod dns_records;
mod host;
mod mail;
mod sites;
mod zone;

use self::{dns_records::*, host::*, mail::*, sites::*, zone::*};
pub use self::{
    dns_records::{Rrset, dns_status},
    host::system_files,
    mail::{dkim_unsigned, stalwart},
    sites::{renew, restart_panel_if_stale, web},
    zone::{knot, own_records, tsig_secret},
};

/// One thing `apply` keeps as `posthold.toml` says, and `check` reports on.
/// Each lives in its own file, its apply and check side by side.
struct Part {
    /// Makes it match. `None` when another command keeps it, as `backup setup`
    /// keeps the backups.
    apply: Option<fn(&Config) -> Result<()>>,
    /// Reports where it differs. An `Err` stops the check, and the report
    /// records why.
    check: fn(&Config, &Stalwart, &mut Report) -> Result<()>,
}

/// In the order `apply` runs them: Knot before Stalwart, which publishes
/// through it; the `[[record]]` tables after Stalwart's records, which they
/// may not collide with; the websites last, since their certificates come
/// by DNS.
const PARTS: [Part; 6] = [
    Part { apply: Some(system_files), check: host::check },
    Part { apply: Some(knot), check: zone::check },
    Part { apply: Some(stalwart), check: mail::check },
    Part { apply: Some(custom_records), check: dns_records::check },
    Part { apply: Some(web), check: sites::check },
    Part { apply: None, check: backups::check },
];

pub fn apply(cfg: &Config) -> Result<()> {
    // On a server still running `posthold serve`, nginx takes over first. That
    // unit restarts the daemon whenever it stops, and this binary has no `serve`:
    // if a later step failed with the unit still there, the next restart or
    // reboot would leave ports 443 and 80 to a unit that only fails. Stalwart
    // already listens behind a PROXY header on its loopback port, where nginx
    // connects.
    if std::path::Path::new(&units::file(units::OLD_SERVE)).exists() {
        take_over_from_serve(cfg)?;
    }
    // The Stalwart this release pins; an upgrade may bring a new one.
    install::stalwart_binary()?;
    for apply in PARTS.iter().filter_map(|p| p.apply) {
        apply(cfg)?;
    }
    println!("apply: done");
    Ok(())
}

/// `posthold check`: prints each finding as it is found; fails when any check failed.
pub fn check(cfg: &Config) -> Result<()> {
    let report = check_report(cfg, Report::echoing());
    if let Some(e) = report.error {
        return Err(e);
    }
    match report.fails() {
        0 => Ok(()),
        n => Err(format!("{n} check(s) failed")),
    }
}

/// Every check, into `r`. When one cannot run at all, such as when Stalwart
/// does not answer, the report keeps what it found and records why it stopped.
/// The disk and how the outside sees this server need no Stalwart, so they
/// run either way: a full disk is a common reason Stalwart stops.
pub fn check_report(cfg: &Config, mut r: Report) -> Report {
    if let Err(e) = run_checks(cfg, &mut r) {
        r.error = Some(e);
    }
    check_disk(cfg, &mut r);
    // Reverse DNS, port 25, and each zone's delegation and DS at its parent.
    crate::reach::check(cfg, &mut r);
    r
}

fn run_checks(cfg: &Config, r: &mut Report) -> Result<()> {
    let s = Stalwart::local()?;
    for part in &PARTS {
        (part.check)(cfg, &s, r)?;
    }
    Ok(())
}

fn join(values: &std::collections::BTreeSet<String>) -> String {
    values.iter().cloned().collect::<Vec<_>>().join(", ")
}
