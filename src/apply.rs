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
    changes::{ApplyReport, Component},
    config::{Config, Fqdn},
    dns::{self, Transport},
    findings::{Fix, Keeper, Level, Managed, Report},
    firewall::Ruleset,
    install,
    knot::{self, Knot, KnotConf, Rdata, Record, TsigKey},
    nginx::NginxConf,
    panel, paths, probe, release, s3, ssh,
    stalwart::{self, Stalwart, StsPolicy},
    system, units, web,
};
use registry::schema::{
    enums::{AcmeChallengeType, DkimRotationStage, MtaIpStrategy, OAuthGrantType, OAuthScope},
    enums::{DnsRecordType, NetworkListenerProtocol, PolicyEnforcement, ServiceProtocol},
    structs::{
        AcmeProvider, Application, Certificate, CertificateManagement, CertificateManagementProperties, DkimSignature, DnsManagement,
        DnsManagementProperties, DnsServer, Domain, MailingList, MtaConnectionIpHost, MtaConnectionStrategy, MtaRoute, NetworkListener,
        OAuthClient, Task, TaskStatus,
    },
};
use registry::types::{list::List, map::Map};
#[cfg(test)]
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
    dns_records::{Rrset, dns_status, validate_records},
    host::system_files,
    mail::{dkim_unsigned, stalwart},
    sites::{renew, restart_panel_if_stale, web},
    zone::{knot, knot_conf, own_records, tsig_secret},
};

/// Each phase observes its dependencies after the preceding writes have
/// taken effect. The compiler requires both commands to handle every phase.
#[derive(Clone, Copy)]
enum Phase {
    Host,
    Zones,
    Mail,
    Records,
    Web,
    Backups,
}

impl Phase {
    const ORDER: [Self; 6] = [Self::Host, Self::Zones, Self::Mail, Self::Records, Self::Web, Self::Backups];

    fn execute(self, cfg: &Config, report: &mut ApplyReport) -> Result<()> {
        match self {
            Self::Host => system_files(cfg, report),
            Self::Zones => knot(cfg, report),
            Self::Mail => stalwart(cfg, report),
            Self::Records => custom_records(cfg, report),
            Self::Web => web(cfg, report),
            // Backup runs and S3 setup are explicit workflows.
            Self::Backups => Ok(()),
        }
    }

    fn check(self, cfg: &Config, client: &Result<Stalwart>, r: &mut Report) -> Result<()> {
        let mail = || client.as_ref().map_err(Clone::clone);
        match self {
            Self::Host => host::check(cfg, r),
            Self::Zones => zone::check(cfg, r),
            Self::Mail => mail::check(cfg, mail()?, r),
            Self::Records => dns_records::check(cfg, mail()?, r),
            Self::Web => {
                sites::check_web(cfg, r);
                sites::check_panel(cfg, mail()?, r);
                Ok(())
            }
            Self::Backups => backups::check(cfg, r),
        }
    }
}

pub fn apply(cfg: &Config) -> Result<()> {
    execute(cfg, &mut ApplyReport::echoing())?;
    println!("apply: done");
    Ok(())
}

/// Also used by the root queue, which keeps changes even if a later phase fails.
pub fn execute(cfg: &Config, report: &mut ApplyReport) -> Result<()> {
    // On a server still running `posthold serve`, nginx takes over first. That
    // unit restarts the daemon whenever it stops, and this binary has no `serve`:
    // if a later step failed with the unit still there, the next restart or
    // reboot would leave ports 443 and 80 to a unit that only fails. Stalwart
    // already listens behind a PROXY header on its loopback port, where nginx
    // connects.
    if std::path::Path::new(&units::file(units::OLD_SERVE)).exists() {
        take_over_from_serve(cfg, report)?;
    }
    // The Stalwart this release pins; an upgrade may bring a new one.
    install::stalwart_binary()?;
    for phase in Phase::ORDER {
        phase.execute(cfg, report)?;
    }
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
/// does not answer, the report keeps the errors and continues independent checks.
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
    let client = Stalwart::local();
    let mut errors = Vec::new();
    for phase in Phase::ORDER {
        if let Err(e) = phase.check(cfg, &client, r)
            && !errors.contains(&e)
        {
            errors.push(e);
        }
    }
    if errors.is_empty() { Ok(()) } else { Err(errors.join("\n")) }
}

fn join(values: &std::collections::BTreeSet<String>) -> String {
    values.iter().cloned().collect::<Vec<_>>().join(", ")
}
