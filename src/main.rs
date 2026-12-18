//! `posthold`: one command that runs a mail server on Debian 13 with
//! Stalwart (mail) and Knot DNS (authoritative, DNSSEC).
//!
//!   posthold install              set up this server; asks five questions
//!   posthold apply                make the system match /etc/posthold/posthold.toml
//!   posthold check                report drift, DNS and firewall status
//!   posthold backup setup         choose the S3 bucket; turns on nightly backups
//!   posthold backup               take a backup now
//!   posthold restore              rebuild a fresh server from its backup
//!   posthold panel                the panel, behind nginx on a local socket (run by systemd)
//!   posthold renew                order website certificates that are missing or due
//!   posthold report               mail check's problems to admin_email if they changed
//!   posthold migrate <user-data>  import a Mail-in-a-Box /home/user-data
//!   posthold upgrade              install the newest release, backing up first
//!   posthold --version            print Posthold's version and the Stalwart it pins

mod acme;
mod apply;
mod backup;
mod blocklist;
mod config;
mod dns;
mod findings;
mod firewall;
mod install;
mod knot;
mod miab;
mod nginx;
mod panel;
mod paths;
mod probe;
mod reach;
mod records;
mod release;
mod report;
mod rustic_s3;
mod s3;
mod sshsig;
mod stalwart;
mod system;
mod upgrade;
mod web;

use config::Config;
use stalwart::Stalwart;
use std::process::ExitCode;

const USAGE: &str = "usage: posthold install | apply | check | backup [setup] | restore | panel | renew | report | queue | migrate <mail-in-a-box user-data dir> | upgrade | --version";

fn main() -> ExitCode {
    // Other crates also compile in ring; every TLS client and server here uses aws-lc-rs.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    // Commands that change the server run one at a time. `queue` locks per
    // change instead: it starts the backup and renew services and waits for them.
    let _lock = match args.as_slice() {
        ["install" | "apply" | "backup" | "restore" | "renew" | "upgrade"] | ["backup", "setup"] | ["migrate", _] => match system::lock() {
            Ok(lock) => Some(lock),
            Err(e) => {
                eprintln!("error: {e}");
                return ExitCode::FAILURE;
            }
        },
        _ => None,
    };
    let result = match args.as_slice() {
        ["install"] => install::install(),
        ["apply"] => Config::load().and_then(|c| apply::apply(&c)),
        ["check"] => Config::load().and_then(|c| apply::check(&c)),
        ["backup"] => Config::load().and_then(|c| backup::run(&c)),
        ["backup", "setup"] => Config::load().and_then(|c| backup::setup(&c)),
        ["restore"] => backup::restore(),
        ["panel"] => panel::run(),
        ["renew"] => Config::load().and_then(|c| apply::renew(&c)),
        ["report"] => Config::load().and_then(|c| report::run(&c)),
        // Loads posthold.toml itself, after taking the requests.
        ["queue"] => panel::run_queue(),
        ["--version"] => {
            println!("posthold {} (Stalwart {})", env!("CARGO_PKG_VERSION"), release::STALWART_VERSION);
            Ok(())
        }
        ["upgrade"] => Config::load().and_then(|c| upgrade::run(&c)),
        ["migrate", dir] => Config::load().and_then(|c| miab::migrate(&c, &Stalwart::local()?, dir)),
        _ => Err(USAGE.into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
