//! The versions this Posthold release installs. Nothing floats.
//!
//! Stalwart's version must match the `registry` crate tag in Cargo.toml:
//! the types Posthold compiles against are the ones the server speaks.

pub const STALWART_VERSION: &str = "1.4.0";
pub const STALWART_URL: &str = "https://github.com/stalwartlabs/stalwart/releases/download/v1.4.0/stalwart-x86_64-unknown-linux-gnu.tar.gz";
pub const STALWART_SHA256: &str = "e58c4731a9825bb2e0d0a63108c055cc809d8130558592602ff8068750027f52";

/// Bulwark Lite webmail, served by Stalwart under `/webmail`. Posthold
/// downloads it, checks the pinned SHA-256 (as GitHub lists it for the
/// release asset) and points Stalwart at the local copy, so Stalwart never
/// fetches code from the internet to serve beside JMAP.
pub const BULWARK_URL: &str = "https://github.com/bulwarkmail/webmail/releases/download/1.26.3/bulwark-lite-stalwart.zip";
pub const BULWARK_SHA256: &str = "2310b5aa09c3c63aa244cfc16a6603f0045338ce732c966686592126949c6c00";
/// The checked copy; the version is in the name, so a new pin is a new file.
pub const BULWARK_FILE: &str = "/usr/local/share/posthold/bulwark-lite-stalwart-1.26.3.zip";
/// Present from the moment a new copy is saved until Stalwart has loaded
/// it, so an `apply` that stopped in between tells Stalwart on its next run.
pub const BULWARK_RELOAD: &str = "/usr/local/share/posthold/reload-webmail";

/// What Stalwart's webmail application loads: the checked copy.
pub fn bulwark_resource() -> String {
    format!("file://{BULWARK_FILE}")
}

/// Debian packages. Their versions follow Debian 13 security updates.
pub const PACKAGES: [&str; 4] = ["knot", "nftables", "unattended-upgrades", "ca-certificates"];

/// nginx on ports 443 and 80, with `stream` for the passthrough to Stalwart,
/// and logrotate for Debian's rotation of its logs. `apply` installs them
/// itself, masking nginx first (see `apply::web`), so install, restore and
/// an upgrade from `posthold serve` take one path.
pub const NGINX_PACKAGES: [&str; 3] = ["nginx", "libnginx-mod-stream", "logrotate"];

/// Where Posthold's own releases live: the repository's GitHub releases.
/// `<base>/latest/download/version` holds the newest version, and
/// `<base>/download/v<version>/` the binary and its `.sig` (`site/README.md`
/// says how they are made). GitHub only delivers them: the signature decides.
const RELEASES: &str = "https://github.com/zkanda/posthold/releases";
/// Tests point this elsewhere; a server always uses GitHub.
const RELEASES_ENV: &str = "POSTHOLD_RELEASES";
/// The release asset that holds its version, from `.github/workflows/release.yml`.
pub const VERSION_ASSET: &str = "version";
/// The binary's file name in a release, from `.github/workflows/release.yml`.
pub const POSTHOLD_ASSET: &str = "posthold-x86_64-linux";

/// The key releases are signed with, kept off GitHub and off posthold.org:
/// `ssh-keygen -Y sign -n posthold-release`. `upgrade` installs nothing it
/// doesn't verify. The install commands in `README.md` and
/// `site/index.html` carry the same key.
pub const SIGNING_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPMSGkTNRsBF9QmyOiOWeJw8Y3/bHKL8URQgEY70GaNJ";
/// The namespace in each release signature.
pub const SIGNING_NAMESPACE: &str = "posthold-release";

/// The releases' base address: GitHub, unless `POSTHOLD_RELEASES` names another.
pub fn releases() -> String {
    std::env::var(RELEASES_ENV).map(|u| u.trim_end_matches('/').to_string()).unwrap_or_else(|_| RELEASES.to_string())
}
