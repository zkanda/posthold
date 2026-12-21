//! Small, checked wrappers around the OS: commands, files, services.

use std::{
    io::Read,
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, String>;

/// Held while a command changes the server; released when dropped, or when
/// the process exits or `exec`s (the file is opened close-on-exec).
pub struct Lock(#[allow(dead_code)] std::fs::File);

/// Takes `paths::LOCK`, waiting for the command that holds it. Then, if
/// this process runs the installed binary, it checks that the binary was not
/// replaced since it started: an upgrade meanwhile would leave it running the
/// old release's code, which could undo part of the new one, such as the
/// Stalwart version. It stops instead, and asks to be run again. `install`
/// from a downloaded binary is not the installed one, and goes on.
pub fn lock() -> Result<Lock> {
    let lock = lock_at(crate::paths::LOCK, || eprintln!("posthold: waiting for another posthold command to finish"))?;
    if running_an_old_release() {
        return Err("posthold was upgraded since this command started; run it again, so the new release does it".into());
    }
    Ok(lock)
}

/// Whether this process runs `/usr/local/bin/posthold` as it was before
/// another file took that name.
fn running_an_old_release() -> bool {
    use std::os::unix::fs::MetadataExt;
    let running = std::fs::read_link("/proc/self/exe").map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
    // The kernel adds " (deleted)" once the file it ran is replaced.
    if running.trim_end_matches(" (deleted)") != crate::paths::POSTHOLD_BIN {
        return false;
    }
    let id = |m: std::fs::Metadata| (m.dev(), m.ino());
    match (std::fs::metadata("/proc/self/exe"), std::fs::metadata(crate::paths::POSTHOLD_BIN)) {
        (Ok(running), Ok(installed)) => id(running) != id(installed),
        _ => false,
    }
}

fn lock_at(path: &str, waiting: impl FnOnce()) -> Result<Lock> {
    use rustix::fs::{FlockOperation, flock};
    let file = std::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)
        .map_err(|e| match e.kind() {
            // The commands that lock all change the server: say what fixes it.
            std::io::ErrorKind::PermissionDenied => "run posthold as root".to_string(),
            _ => format!("{path}: {e}"),
        })?;
    match flock(&file, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => {}
        Err(rustix::io::Errno::WOULDBLOCK) => {
            waiting();
            flock(&file, FlockOperation::LockExclusive).map_err(|e| format!("{path}: {e}"))?;
        }
        Err(e) => return Err(format!("{path}: {e}")),
    }
    Ok(Lock(file))
}

/// Runs a command and returns its stdout; fails with its stderr.
pub fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Runs a command with its output kept back, and shown, the last 40 lines
/// of it, only if the command fails.
pub fn run_quiet(cmd: &str, args: &[&str], env: &[(&str, &str)]) -> Result<()> {
    let out = Command::new(cmd).args(args).envs(env.iter().copied()).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let text = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    Err(format!("{cmd} {} failed ({}):\n{}", args.join(" "), out.status, last_lines(&text, 40)))
}

/// The last `n` lines of `text`.
fn last_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.trim_end().lines().collect();
    lines[lines.len().saturating_sub(n)..].join("\n")
}

/// Owner of a written file: `root:root` unless given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Owner(pub &'static str, pub &'static str);
pub const ROOT: Owner = Owner("root", "root");
/// Root's files that `posthold panel` reads: its group may read them.
pub const PANEL_READS: Owner = Owner("root", crate::paths::PANEL_USER);

/// Writes `contents` atomically with `mode` and `owner`. Returns `true` if the
/// file changed. A file with the same contents keeps its mode and owner fixed.
///
/// The new file gets its mode, owner and contents through its own descriptor
/// and reaches the disk before it takes the old one's name; the directory is
/// synced after, so a power loss leaves the old file or the new one, never an
/// empty one.
pub fn write_file(path: &str, contents: &str, mode: u32, owner: Owner) -> Result<bool> {
    let changed = std::fs::read_to_string(path).map(|old| old != contents).unwrap_or(true);
    if changed {
        let dir = Path::new(path).parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let tmp = format!("{path}.posthold-new");
        let file = create_with_mode(&tmp, contents, mode)?;
        let fail = |e: std::io::Error| format!("{tmp}: {e}");
        file.set_permissions(std::fs::Permissions::from_mode(mode)).map_err(fail)?;
        std::os::unix::fs::fchown(&file, Some(uid(owner.0)?), Some(gid(owner.1)?)).map_err(fail)?;
        file.sync_all().map_err(fail)?;
        drop(file);
        std::fs::rename(&tmp, path).map_err(|e| format!("{path}: {e}"))?;
        std::fs::File::open(dir).and_then(|d| d.sync_all()).map_err(|e| format!("{}: {e}", dir.display()))?;
    } else {
        set_mode_owner(path, mode, &owner)?;
    }
    Ok(changed)
}

/// Writes a new file that has `mode` from its creation, so a key is never
/// readable by others, even for a moment. A file left at `path` by an
/// interrupted run is removed first: a mode applies only when a file is created.
/// `create_new` also refuses a link put in its place.
fn create_with_mode(path: &str, contents: &str, mode: u32) -> Result<std::fs::File> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(format!("{path}: {e}")),
        _ => {}
    }
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(path).map_err(|e| format!("{path}: {e}"))?;
    std::io::Write::write_all(&mut file, contents.as_bytes()).map_err(|e| format!("{path}: {e}"))?;
    Ok(file)
}

fn set_mode_owner(path: &str, mode: u32, owner: &Owner) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{path}: {e}"))?;
    run("chown", &[&format!("{}:{}", owner.0, owner.1), path]).map(|_| ())
}

/// Whether `path` (not followed if a link) has `mode` and `owner`.
pub fn has_mode_owner(path: &str, mode: u32, owner: &Owner) -> Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::symlink_metadata(path).map_err(|e| format!("{path}: {e}"))?;
    Ok(!m.file_type().is_symlink() && m.mode() & 0o7777 == mode && m.uid() == uid(owner.0)? && m.gid() == gid(owner.1)?)
}

/// Gives `path` `mode` and `owner` unless it has them. `true` if it changed.
pub fn ensure_mode_owner(path: &str, mode: u32, owner: &Owner) -> Result<bool> {
    if has_mode_owner(path, mode, owner)? {
        return Ok(false);
    }
    set_mode_owner(path, mode, owner)?;
    Ok(true)
}

/// A user's numeric id.
pub fn uid(user: &str) -> Result<u32> {
    let out = run("id", &["-u", user])?;
    out.trim().parse().map_err(|_| format!("id -u {user}: {}", out.trim()))
}

/// A group's numeric id.
pub fn gid(group: &str) -> Result<u32> {
    let out = run("getent", &["group", group])?;
    group_id(&out).ok_or_else(|| format!("getent group {group}: {}", out.trim()))
}

/// The id in a `getent group` line: `name:x:gid:members`.
fn group_id(line: &str) -> Option<u32> {
    line.trim().split(':').nth(2)?.parse().ok()
}

/// Creates a system user with a group of its own name, no login and no home
/// directory, unless it exists. `true` if it created it.
pub fn system_user(name: &str, home: &str) -> Result<bool> {
    if run("id", &["-u", name]).is_ok() {
        return Ok(false);
    }
    run("useradd", &["--system", "--user-group", "--home-dir", home, "--no-create-home", "--shell", "/usr/sbin/nologin", name])?;
    Ok(true)
}

pub fn remove_file(path: &str) -> Result<()> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{path}: {e}")),
    }
}

pub fn systemctl(args: &[&str]) -> Result<()> {
    run("systemctl", args).map(|_| ())
}

/// `n` random bytes, base64-encoded.
pub fn random_base64(n: usize) -> Result<String> {
    use base64::Engine;
    let mut buf = vec![0u8; n];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut buf)).map_err(|e| format!("/dev/urandom: {e}"))?;
    Ok(base64::engine::general_purpose::STANDARD.encode(buf))
}

/// A random password of letters and digits.
pub fn random_password() -> Result<String> {
    Ok(random_base64(24)?.chars().filter(char::is_ascii_alphanumeric).take(24).collect())
}

/// Retries `f` about once a second until it succeeds or `secs` seconds have
/// passed. Silent for the first few seconds; then says what it is waiting
/// for, and every 30 seconds why it is still waiting.
pub fn wait_for<T>(what: &str, secs: u64, mut f: impl FnMut() -> Result<T>) -> Result<T> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(secs);
    let mut next_report = start + Duration::from_secs(30);
    let mut waiting = false;
    loop {
        let last = match f() {
            Ok(v) => {
                if waiting {
                    println!("{what}: ready after {}s", start.elapsed().as_secs());
                }
                return Ok(v);
            }
            Err(e) => e,
        };
        let now = Instant::now();
        if now >= deadline {
            return Err(format!("timed out after {secs}s waiting for {what}: {last}"));
        }
        if !waiting && now >= start + Duration::from_secs(3) {
            println!("waiting for {what} (up to {secs}s)...");
            waiting = true;
        } else if waiting && now >= next_report {
            println!("  still waiting for {what} after {}s: {last}", start.elapsed().as_secs());
            next_report += Duration::from_secs(30);
        }
        thread::sleep(Duration::from_secs(1).min(deadline - now));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_staged_file_has_its_mode_from_the_start() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("posthold-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("example.org.key.posthold-new");
        let path = path.to_str().unwrap();
        // Left by an interrupted run, readable by everyone.
        std::fs::write(path, "old").unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
        super::create_with_mode(path, "secret", 0o600).unwrap();
        assert_eq!(std::fs::metadata(path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(std::fs::read_to_string(path).unwrap(), "secret");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn write_file_writes_once_with_mode_and_owner() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let me = |flag| -> &'static str { super::run("id", &[flag]).unwrap().trim().to_string().leak() };
        let owner = super::Owner(me("-un"), me("-gn"));
        let dir = std::env::temp_dir().join(format!("posthold-write-{}", std::process::id()));
        let path = dir.join("sub").join("session.key");
        let path = path.to_str().unwrap();
        assert!(super::write_file(path, "one", 0o640, owner).unwrap());
        assert!(!super::write_file(path, "one", 0o640, owner).unwrap());
        assert!(super::write_file(path, "two", 0o600, owner).unwrap());
        let m = std::fs::metadata(path).unwrap();
        assert_eq!((m.permissions().mode() & 0o777, m.uid()), (0o600, super::uid(owner.0).unwrap()));
        assert_eq!(std::fs::read_to_string(path).unwrap(), "two");
        assert!(!std::path::Path::new(&format!("{path}.posthold-new")).exists());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    use super::{group_id, last_lines, lock_at, wait_for};

    #[test]
    fn a_second_command_waits_for_the_lock() {
        let dir = std::env::temp_dir().join(format!("posthold-lock-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("posthold.lock").to_string_lossy().into_owned();
        let first = lock_at(&path, || panic!("nothing holds it yet")).unwrap();
        let (waiting_tx, waiting_rx) = std::sync::mpsc::channel();
        let (through_tx, through_rx) = std::sync::mpsc::channel();
        let second = {
            let path = path.clone();
            std::thread::spawn(move || {
                let lock = lock_at(&path, || waiting_tx.send(()).unwrap()).unwrap();
                through_tx.send(()).unwrap();
                drop(lock);
            })
        };
        // The second one reports that it waits, and stays waiting while the first holds the lock.
        waiting_rx.recv_timeout(Duration::from_secs(5)).expect("the second command said it was waiting");
        assert!(through_rx.recv_timeout(Duration::from_millis(200)).is_err(), "it got through while the lock was held");
        drop(first);
        through_rx.recv_timeout(Duration::from_secs(5)).expect("it got through once the lock was free");
        second.join().unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("link")).unwrap();
        assert!(lock_at(&dir.join("link").to_string_lossy(), || ()).is_err(), "a link is refused");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn group_id_reads_getent_lines() {
        assert_eq!(group_id("posthold-web:x:997:\n"), Some(997));
        assert_eq!(group_id("root:x:0:"), Some(0));
        assert_eq!(group_id("broken"), None);
        assert_eq!(group_id(""), None);
    }
    use std::time::{Duration, Instant};

    #[test]
    fn last_lines_keeps_the_end() {
        assert_eq!(last_lines("a\nb\nc\n", 2), "b\nc");
        assert_eq!(last_lines("a\n", 5), "a");
        assert_eq!(last_lines("", 3), "");
    }

    #[test]
    fn wait_for_returns_once_ready() {
        let mut tries = 0;
        let got = wait_for("test", 10, || {
            tries += 1;
            if tries < 3 { Err("not yet".to_string()) } else { Ok(tries) }
        });
        assert_eq!(got, Ok(3));
    }

    #[test]
    fn wait_for_stops_at_the_deadline_in_seconds() {
        let start = Instant::now();
        let got: Result<(), String> = wait_for("test", 2, || {
            std::thread::sleep(Duration::from_millis(700)); // slow attempts must not stretch the deadline
            Err("never".to_string())
        });
        let elapsed = start.elapsed();
        assert!(got.unwrap_err().contains("timed out after 2s"));
        assert!(elapsed < Duration::from_millis(3500), "{elapsed:?}");
    }
}
