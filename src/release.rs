//! The versions this Posthold release installs. Nothing floats.
//!
//! Stalwart's version must match the `registry` crate tag in Cargo.toml:
//! the types Posthold compiles against are the ones the server speaks.

pub const STALWART_VERSION: &str = "1.3.0";
pub const STALWART_URL: &str = "https://github.com/stalwartlabs/stalwart/releases/download/v1.3.0/stalwart-x86_64-unknown-linux-gnu.tar.gz";
pub const STALWART_SHA256: &str = "e5c275d312c36d213248d1c68227424a7eb4d2dc533c93e44c41913097fcdcdb";

/// Bulwark Lite webmail, served by Stalwart under `/webmail`.
pub const BULWARK_URL: &str = "https://github.com/bulwarkmail/webmail/releases/download/1.23.0/bulwark-lite-stalwart.zip";

/// Debian packages. Their versions follow Debian 13 security updates.
pub const PACKAGES: [&str; 4] = ["knot", "nftables", "unattended-upgrades", "ca-certificates"];

/// Where Posthold's own releases live: static files on the project's website.
/// `<base>/latest` holds the newest version; `<base>/<version>/` holds
/// the binary and its `.sha256`, as the release workflow writes them.
const RELEASES: &str = "https://posthold.org/releases";
/// Tests point this elsewhere; a server always uses posthold.org.
const RELEASES_ENV: &str = "POSTHOLD_RELEASES";
/// The binary's file name in a release, from `.github/workflows/release.yml`.
pub const POSTHOLD_ASSET: &str = "posthold-x86_64-linux";

/// The releases' base address: posthold.org, unless `POSTHOLD_RELEASES` names another.
pub fn releases() -> String {
    std::env::var(RELEASES_ENV).map(|u| u.trim_end_matches('/').to_string()).unwrap_or_else(|_| RELEASES.to_string())
}
