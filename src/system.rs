//! Small, checked wrappers around the OS: commands, files, services.

use std::{
    io::Read,
    os::unix::fs::PermissionsExt,
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

pub type Result<T> = std::result::Result<T, String>;

/// Runs a command and returns its stdout; fails with its stderr.
pub fn run(cmd: &str, args: &[&str]) -> Result<String> {
    let out = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd}: {e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(format!("{cmd} {}: {}", args.join(" "), String::from_utf8_lossy(&out.stderr).trim()))
    }
}

/// Runs a command with its output shown to the admin.
pub fn run_visible(cmd: &str, args: &[&str], env: &[(&str, &str)]) -> Result<()> {
    let status = Command::new(cmd).args(args).envs(env.iter().copied()).status().map_err(|e| format!("{cmd}: {e}"))?;
    if status.success() { Ok(()) } else { Err(format!("{cmd} {} failed ({status})", args.join(" "))) }
}

/// Owner of a written file: `root:root` unless given.
pub struct Owner(pub &'static str, pub &'static str);
pub const ROOT: Owner = Owner("root", "root");

/// Writes `contents` atomically with `mode` and `owner`. Returns `true` if the
/// file changed. A file with the same contents keeps its mode and owner fixed.
pub fn write_file(path: &str, contents: &str, mode: u32, owner: Owner) -> Result<bool> {
    let changed = std::fs::read_to_string(path).map(|old| old != contents).unwrap_or(true);
    if changed {
        if let Some(dir) = Path::new(path).parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let tmp = format!("{path}.posthold-new");
        std::fs::write(&tmp, contents).map_err(|e| format!("{tmp}: {e}"))?;
        set_mode_owner(&tmp, mode, &owner)?;
        std::fs::rename(&tmp, path).map_err(|e| format!("{path}: {e}"))?;
    } else {
        set_mode_owner(path, mode, &owner)?;
    }
    Ok(changed)
}

fn set_mode_owner(path: &str, mode: u32, owner: &Owner) -> Result<()> {
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).map_err(|e| format!("{path}: {e}"))?;
    run("chown", &[&format!("{}:{}", owner.0, owner.1), path]).map(|_| ())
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
    use super::wait_for;
    use std::time::{Duration, Instant};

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
