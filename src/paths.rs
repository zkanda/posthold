//! Every file and URL Posthold touches. Fixed: there is one layout.

/// The admin's desired state.
pub const CONFIG: &str = "/etc/posthold/posthold.toml";
/// Root-only directory for Posthold's secrets.
pub const SECRETS_DIR: &str = "/etc/posthold";
/// TSIG secret Stalwart signs its DNS updates with.
pub const TSIG_KEY: &str = "/etc/posthold/stalwart.tsig";
/// Stalwart administrator credentials returned by the bootstrap call.
pub const STALWART_ADMIN: &str = "/etc/posthold/stalwart-admin.toml";
/// Exists only while Stalwart is in bootstrap mode during `posthold install`.
pub const BOOTSTRAP_ENV: &str = "/etc/posthold/bootstrap.env";

pub const KNOT_CONF: &str = "/etc/knot/knot.conf";
pub const KNOT_STORAGE: &str = "/var/lib/knot";
pub const KNOT_RUNDIR: &str = "/run/knot";

pub const STALWART_BIN: &str = "/usr/local/bin/stalwart";
pub const POSTHOLD_BIN: &str = "/usr/local/bin/posthold";
pub const STALWART_UNIT: &str = "/etc/systemd/system/stalwart.service";
/// Written by Stalwart's bootstrap; holds only the data store location.
pub const STALWART_CONF: &str = "/etc/stalwart/config.json";
pub const STALWART_DATA: &str = "/var/lib/stalwart/data/";
pub const STALWART_LOGS: &str = "/var/log/stalwart/";
/// Posthold reaches Stalwart only here; the listener is bound to loopback.
pub const STALWART_URL: &str = "http://127.0.0.1:8080";

pub const NFTABLES_CONF: &str = "/etc/nftables.conf";
pub const AUTO_UPGRADES: &str = "/etc/apt/apt.conf.d/20auto-upgrades";
/// Present only where cloud-init runs; keeps it from resetting the hostname at boot.
pub const CLOUD_INIT_DIR: &str = "/etc/cloud/cloud.cfg.d";
pub const CLOUD_INIT_HOSTNAME: &str = "/etc/cloud/cloud.cfg.d/99-posthold-hostname.cfg";
pub const ETC_HOSTS: &str = "/etc/hosts";
