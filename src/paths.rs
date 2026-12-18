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

/// Backup: S3 keys and the repository password, root-only.
pub const BACKUP_SECRETS: &str = "/etc/posthold/backup.toml";
/// The local backup repository, root only. Copy it off the server to restore from it.
pub const LOCAL_REPO: &str = "/var/backups/posthold";
/// Posthold's state: the backup staging and restore directories.
pub const STATE_DIR: &str = "/var/lib/posthold";
pub const CACHE_DIR: &str = "/var/cache/posthold";
/// rustic's local cache of the repository index.
pub const BACKUP_CACHE: &str = "/var/cache/posthold/rustic";
/// Each program writes its part here; the directory is one snapshot.
pub const BACKUP_STAGING: &str = "/var/lib/posthold/staging";
pub const STAGED_STALWART: &str = "/var/lib/posthold/staging/stalwart";
pub const STAGED_POSTHOLD: &str = "/var/lib/posthold/staging/posthold";
pub const STAGED_KNOT_PARENT: &str = "/var/lib/posthold/staging/knot";
pub const STAGED_KNOT: &str = "/var/lib/posthold/staging/knot/zones";
/// Where `posthold restore` downloads the snapshot.
pub const BACKUP_RESTORE: &str = "/var/lib/posthold/restore";
pub const BACKUP_SERVICE: &str = "/etc/systemd/system/posthold-backup.service";
pub const BACKUP_TIMER: &str = "/etc/systemd/system/posthold-backup.timer";

/// The nightly status mail: its units, and the problems it last mailed.
pub const REPORT_SERVICE: &str = "/etc/systemd/system/posthold-report.service";
pub const REPORT_TIMER: &str = "/etc/systemd/system/posthold-report.timer";
pub const REPORT_STATE: &str = "/var/lib/posthold/last-report";

/// The custom record values Posthold added to Knot, to withdraw once they leave the config.
pub const RECORDS_STATE: &str = "/var/lib/posthold/custom-records.json";

/// Websites: one directory per hosted domain, uploaded over SFTP.
pub const WWW_DIR: &str = "/var/lib/posthold/www";
/// The websites' certificates: `<domain>.crt` (chain) and `<domain>.key`, root's, the chains readable by the panel, the keys by root alone (nginx reads them).
pub const CERTS_DIR: &str = "/var/lib/posthold/certs";
/// The Let's Encrypt account Posthold orders the websites' certificates with.
pub const ACME_ACCOUNT: &str = "/etc/posthold/acme-account.json";
/// Challenge values Posthold put in its zones and has not removed yet:
/// what an interrupted order left behind, removed by the next run.
pub const ACME_CHALLENGES: &str = "/var/lib/posthold/acme-challenges.json";
/// Stalwart's HTTPS listener, behind nginx's `stream` on port 443. It trusts PROXY headers from loopback.
pub const STALWART_HTTPS: &str = "127.0.0.1:8443";
/// The unprivileged user `posthold panel` runs as. Its group reads the
/// certificates and the panel's files; it owns only the panel's queue.
pub const PANEL_USER: &str = "posthold-web";
pub const PANEL_UNIT: &str = "/etc/systemd/system/posthold-panel.service";
/// The panel's socket, in the unit's runtime directory; nginx proxies to it.
pub const PANEL_SOCKET: &str = "/run/posthold/panel.sock";
/// One command at a time changes the server: each holds this file's lock.
/// Not in `/run/posthold`, which belongs to the panel's unit.
pub const LOCK: &str = "/run/posthold.lock";
/// The unit of `posthold serve`, the daemon nginx replaced: `apply` removes it.
pub const OLD_SERVE_UNIT: &str = "/etc/systemd/system/posthold-serve.service";

/// nginx: ports 443 and 80. Posthold writes the whole file.
pub const NGINX_CONF: &str = "/etc/nginx/nginx.conf";
/// Where `stream` hands Posthold's own names, still encrypted, to `http`:
/// in the runtime directory [`NGINX_DROPIN`] gives nginx.
pub const NGINX_HTTPS_SOCKET: &str = "/run/nginx-posthold/https.sock";
/// Posthold's additions to Debian's `nginx.service`.
pub const NGINX_DROPIN: &str = "/etc/systemd/system/nginx.service.d/posthold.conf";
/// The user nginx's workers run as (Debian's).
pub const NGINX_USER: &str = "www-data";
pub const NGINX_BIN: &str = "/usr/sbin/nginx";
/// The stream module, from Debian's `libnginx-mod-stream`.
pub const NGINX_STREAM_MODULE: &str = "/usr/lib/nginx/modules/ngx_stream_module.so";
pub const NGINX_LOG_DIR: &str = "/var/log/nginx";
pub const RENEW_SERVICE: &str = "/etc/systemd/system/posthold-renew.service";
pub const RENEW_TIMER: &str = "/etc/systemd/system/posthold-renew.timer";
pub const STAGED_WWW: &str = "/var/lib/posthold/staging/posthold/www";

/// The panel: what `posthold panel` reads (the session key, the latest check)
/// and the one directory it writes, the queue of requests for root.
pub const PANEL_DIR: &str = "/var/lib/posthold/panel";
/// The key the panel signs its cookies with.
pub const PANEL_KEY: &str = "/var/lib/posthold/panel/session.key";
/// The latest check, from the nightly report or the panel's "Run check now".
pub const PANEL_STATUS: &str = "/var/lib/posthold/panel/check.json";
/// Requests from the panel, one JSON file each; `posthold queue` runs them as root.
pub const PANEL_QUEUE: &str = "/var/lib/posthold/panel/queue";
/// The panel's own record of sign-outs: who signed out, and when. The
/// panel's second writable directory; only the panel reads it.
pub const PANEL_SESSIONS: &str = "/var/lib/posthold/panel/sessions";
/// In it: how many times each user signed out. `apply` creates it with the
/// key; missing later, the panel refuses every session.
pub const PANEL_SIGN_OUTS: &str = "/var/lib/posthold/panel/sessions/sign-outs.json";
/// How the panel's latest changes ended, newest first.
pub const PANEL_RESULTS: &str = "/var/lib/posthold/panel/results.json";
/// The latest backup runs, newest first, for the panel.
pub const PANEL_BACKUPS: &str = "/var/lib/posthold/panel/backups.json";
pub const QUEUE_PATH: &str = "/etc/systemd/system/posthold-queue.path";
pub const QUEUE_SERVICE: &str = "/etc/systemd/system/posthold-queue.service";
