//! The versions this Posthold release installs. Nothing floats.
//!
//! Stalwart's version must match the `registry` crate tag in Cargo.toml:
//! the types Posthold compiles against are the ones the server speaks.

pub const STALWART_VERSION: &str = "1.3.0";
pub const STALWART_URL: &str =
    "https://github.com/stalwartlabs/stalwart/releases/download/v1.3.0/stalwart-x86_64-unknown-linux-gnu.tar.gz";
pub const STALWART_SHA256: &str = "e5c275d312c36d213248d1c68227424a7eb4d2dc533c93e44c41913097fcdcdb";

/// Bulwark Lite webmail, served by Stalwart under `/webmail`.
pub const BULWARK_URL: &str = "https://github.com/bulwarkmail/webmail/releases/download/1.23.0/bulwark-lite-stalwart.zip";

/// Debian packages. Their versions follow Debian 13 security updates.
pub const PACKAGES: [&str; 4] = ["knot", "nftables", "unattended-upgrades", "ca-certificates"];
