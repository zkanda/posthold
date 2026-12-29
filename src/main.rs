//! `posthold`: one command that runs a mail server on Debian 13 with
//! Stalwart (mail) and Knot DNS (authoritative, DNSSEC). [`HELP`] lists the
//! commands; `posthold --help` prints it.

mod acme;
mod apply;
mod backup;
mod blocklist;
mod changes;
mod config;
mod desired;
mod dns;
mod findings;
mod firewall;
mod http;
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
mod services;
mod ssh;
mod sshsig;
mod stalwart;
mod system;
mod units;
mod upgrade;
mod web;

use config::Config;
use stalwart::Stalwart;
use std::process::ExitCode;

const HELP: &str = "\
usage: posthold <command>

  install              set up this server; asks five questions
  apply                make the system match /etc/posthold/posthold.toml
  check                report drift, DNS and firewall status
  validate             check /etc/posthold/posthold.toml; changes nothing
  backup setup         choose the S3 bucket; turns on nightly backups
  backup               take a backup now
  restore              rebuild a fresh server from its backup
  upgrade              install the newest release, backing up first
  migrate <user-data>  import a Mail-in-a-Box /home/user-data
  unblock <address>    let an IP address that Stalwart blocked connect again
  renew                order website certificates that are missing or due (hourly timer)
  report               mail check's problems to admin_email if they changed (nightly timer)
  panel                the panel, behind nginx on a local socket (run by systemd)
  queue                run the panel's requests as root (run by systemd)
  --version            print Posthold's version and the Stalwart it pins
  --help               print this

The guide: https://posthold.org/guide/";

/// Parse once. Every command must choose how it participates in the server lock.
#[derive(Debug, PartialEq, Eq)]
enum Command<'a> {
    Install,
    Apply,
    Check,
    Validate,
    Backup,
    BackupSetup,
    Restore,
    Panel,
    Renew,
    Report,
    Queue,
    Help,
    Version,
    Upgrade,
    Migrate(&'a str),
    Unblock(std::net::IpAddr),
}

impl<'a> Command<'a> {
    fn parse(args: &[&'a str]) -> Result<Self, String> {
        Ok(match args {
            ["install"] => Self::Install,
            ["apply"] => Self::Apply,
            ["check"] => Self::Check,
            ["validate"] => Self::Validate,
            ["backup"] => Self::Backup,
            ["backup", "setup"] => Self::BackupSetup,
            ["restore"] => Self::Restore,
            ["panel"] => Self::Panel,
            ["renew"] => Self::Renew,
            ["report"] => Self::Report,
            ["queue"] => Self::Queue,
            ["--help" | "-h" | "help"] => Self::Help,
            ["--version"] => Self::Version,
            ["upgrade"] => Self::Upgrade,
            ["migrate", dir] => Self::Migrate(dir),
            ["unblock", address] => Self::Unblock(address.parse().map_err(|_| format!("{address} is not an IP address"))?),
            _ => return Err(format!("unknown command\n\n{HELP}")),
        })
    }

    fn exclusive(&self) -> bool {
        match self {
            Self::Install
            | Self::Apply
            | Self::Backup
            | Self::BackupSetup
            | Self::Restore
            | Self::Renew
            | Self::Upgrade
            | Self::Migrate(_) => true,
            // Queue takes the lock per edit, and waits for services that take their own lock.
            // Unblock changes nothing Posthold keeps, and must work during a long migration.
            Self::Unblock(_) => false,
            Self::Queue | Self::Check | Self::Validate | Self::Panel | Self::Report | Self::Help | Self::Version => false,
        }
    }

    fn run(self) -> Result<(), String> {
        let _lock = self.exclusive().then(system::lock).transpose()?;
        match self {
            Self::Install => install::install(),
            Self::Apply => apply::apply(&Config::load()?),
            Self::Check => apply::check(&Config::load()?),
            Self::Validate => Config::load().map(|_| println!("validate: {} is valid", paths::CONFIG)),
            Self::Backup => backup::run(&Config::load()?),
            Self::BackupSetup => backup::setup(&Config::load()?),
            Self::Restore => backup::restore(),
            Self::Panel => panel::run(),
            Self::Renew => apply::renew(&Config::load()?, &mut crate::changes::ApplyReport::echoing()),
            Self::Report => report::run(&Config::load()?),
            Self::Queue => panel::run_queue(),
            Self::Help => {
                println!("{HELP}");
                Ok(())
            }
            Self::Version => {
                println!("posthold {} (Stalwart {})", env!("CARGO_PKG_VERSION"), release::STALWART_VERSION);
                Ok(())
            }
            Self::Upgrade => upgrade::run(&Config::load()?),
            Self::Unblock(ip) => Stalwart::local()?.unblock(ip).map(|blocks| match blocks.as_slice() {
                [] => println!("unblock: {ip} was not on Stalwart's list"),
                blocks => println!("unblock: removed {}", blocks.join(", ")),
            }),
            Self::Migrate(dir) => miab::migrate(&Config::load()?, &Stalwart::local()?, dir),
        }
    }
}

fn main() -> ExitCode {
    // Other crates also compile in ring; every TLS client and server here uses aws-lc-rs.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match Command::parse(&args).and_then(Command::run) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
