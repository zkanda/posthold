//! `posthold`: one command that runs a mail server on Debian 13 with
//! Stalwart (mail) and Knot DNS (authoritative, DNSSEC).
//!
//!   posthold install              set up this server; asks four questions
//!   posthold apply                make the system match /etc/posthold/posthold.toml
//!   posthold check                report drift, DNS and firewall status
//!   posthold backup setup         choose the S3 bucket; turns on nightly backups
//!   posthold backup               take a backup now
//!   posthold restore              rebuild a fresh server from its backup
//!   posthold migrate <user-data>  import a Mail-in-a-Box /home/user-data
//!   posthold --version            print Posthold's version and the Stalwart it pins

mod apply;
mod backup;
mod s3;
mod config;
mod dns;
mod firewall;
mod install;
mod knot;
mod miab;
mod paths;
mod release;
mod stalwart;
mod system;

use config::Config;
use stalwart::Stalwart;
use std::process::ExitCode;

const USAGE: &str = "usage: posthold install | apply | check | backup [setup] | restore | migrate <mail-in-a-box user-data dir> | --version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args.as_slice() {
        ["install"] => install::install(),
        ["apply"] => Config::load().and_then(|c| apply::apply(&c)),
        ["check"] => Config::load().and_then(|c| apply::check(&c)),
        ["backup"] => Config::load().and_then(|c| backup::run(&c)),
        ["backup", "setup"] => Config::load().and_then(|c| backup::setup(&c)),
        ["restore"] => backup::restore(),
        ["--version"] => {
            println!("posthold {} (Stalwart {})", env!("CARGO_PKG_VERSION"), release::STALWART_VERSION);
            Ok(())
        }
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
