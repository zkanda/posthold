//! Backups: `backup setup` and `backup` keep them; `check` reads them.

use super::*;

/// Both copies: a snapshot from the last night, and the bucket's lock.
pub(super) fn check_backups(cfg: &Config, r: &mut Report) {
    r.check(units::is_enabled(units::BACKUP_TIMER), "backup", "nightly timer enabled")
        .help("Nightly backups are off", "The timer that runs them is disabled, so no new copies are made.")
        .fix(Fix::run("posthold apply"));
    // The line `check` prints, and the panel's title and detail should it fail.
    let fresh = |r: &mut Report, store: backup::Store, what: &str, copy: &str| {
        let reach = match store {
            backup::Store::Local(_) => "Posthold couldn't open the backup repository on this disk.",
            backup::Store::S3(_) => "The bucket answers, but Posthold couldn't read the backup in it.",
        };
        let (ok, line, title, detail) = match backup::newest_age_hours(&store) {
            Ok(Some(h)) => (
                h < backup::MAX_AGE_HOURS,
                format!("{what}: newest snapshot is {h} h old (limit {} h)", backup::MAX_AGE_HOURS),
                format!("The {copy} is {h} hours old"),
                format!("The nightly backup should keep it under {} hours. Its log says why it didn't.", backup::MAX_AGE_HOURS),
            ),
            Ok(None) => (
                false,
                format!("{what}: no snapshot yet"),
                format!("There is no {copy} yet"),
                "The first one is made at 03:30, or now with `posthold backup`.".to_string(),
            ),
            Err(e) => (false, format!("{what}: {e}"), format!("The {copy} can't be read"), format!("{reach} The error is below.")),
        };
        r.check(ok, "backup", line).help(title, detail).fix(Fix::run("journalctl -u posthold-backup"));
    };
    if cfg.backup.local {
        fresh(r, backup::Store::Local(paths::LOCAL_REPO), "local", "copy on this server");
    } else {
        r.push(Level::Info, "backup", "no copy on this server (local = false)");
    }
    match &cfg.backup.s3 {
        None => {
            r.push(Level::Warn, "backup", "no off-site copy; run `posthold backup setup`")
                .help(
                    "Backups stay on this server",
                    "If its disk dies, mail and settings are gone. An S3 bucket keeps a copy that can't be deleted.",
                )
                .fix(Fix::run("posthold backup setup"));
        }
        Some(target) => {
            // The bucket first: when it doesn't answer, the checks below
            // fail for the same reason, and one problem is enough.
            let lock = match backup::bucket_lock(target) {
                Ok(lock) => lock,
                Err(e) => {
                    let (title, detail, fix) = bucket_problem(target, &e);
                    r.check(false, "backup", format!("bucket {}: {e}", target.bucket)).help(title, detail).fix(fix);
                    return;
                }
            };
            fresh(r, backup::Store::S3(target), "S3", "off-site copy");
            match lock {
                s3::LockState::Default(l) => r.check(
                    l.days >= 30,
                    "backup",
                    format!(
                        "bucket {} locks new objects for {} days ({}{})",
                        target.bucket,
                        l.days,
                        l.mode.to_lowercase(),
                        if l.mode == "GOVERNANCE" { "; a key allowed to bypass governance can still delete" } else { "" }
                    ),
                ),
                _ => r
                    .check(false, "backup", format!("bucket {} does not lock new objects", target.bucket))
                    .help(
                        format!("The bucket {} doesn't lock backups", target.bucket),
                        "Anyone with its key could delete every copy. Object lock must be on for the bucket.",
                    )
                    .fix(Fix::run("posthold backup setup")),
            };
            match backup::bucket_lifecycle(target) {
                Ok(ok) => r
                    .check(ok, "backup", format!("bucket {} removes unused data once unlocked (lifecycle rule)", target.bucket))
                    .help(
                        format!("The bucket {} keeps old data forever", target.bucket),
                        "Without its lifecycle rule, storage grows and so does the bill.",
                    )
                    .fix(Fix::run("posthold backup setup")),
                Err(e) => r.check(false, "backup", format!("bucket {} lifecycle: {e}", target.bucket)),
            };
        }
    }
}

/// What an admin needs to know when the bucket can't be asked: a title, why,
/// and what to do.
pub(super) fn bucket_problem(target: &crate::config::BackupTarget, e: &backup::BucketError) -> (String, String, Fix) {
    use backup::BucketError::{Keys, S3};
    use s3::S3Error::{Refused, Unreachable, Unreadable};
    let bucket = &target.bucket;
    let setup = Fix::run("posthold backup setup");
    match e {
        Keys(_) => (
            "The bucket's keys are missing on this server".into(),
            "Posthold keeps them in /etc/posthold/backup.toml. Enter them again.".into(),
            setup,
        ),
        S3(Unreachable { .. }) => (
            "The bucket doesn't answer".into(),
            format!(
                "Nothing answers at {}. If the provider has an outage, the nightly backup tries again; if the address changed, enter the new one.",
                target.endpoint
            ),
            setup,
        ),
        S3(Refused { code, .. }) if ["InvalidAccessKeyId", "SignatureDoesNotMatch", "AccessDenied"].contains(&code.as_str()) => (
            format!("The bucket {bucket} refuses Posthold's key"),
            "The key was deleted, changed or lost its permissions at the provider. Create a new key there and enter it.".into(),
            setup,
        ),
        S3(Refused { code, .. }) if code == "NoSuchBucket" => (
            format!("The bucket {bucket} is gone"),
            format!("The provider at {} has no bucket by that name. Create one with object lock and enter it.", target.endpoint),
            setup,
        ),
        S3(Refused { code, .. })
            if ["AuthorizationHeaderMalformed", "PermanentRedirect", "IllegalLocationConstraintException"].contains(&code.as_str()) =>
        {
            (
                format!("The bucket {bucket} is in another region"),
                format!(
                    "Posthold asks in region {}, and the provider says the bucket is elsewhere. Enter the right region.",
                    target.region
                ),
                setup,
            )
        }
        S3(Refused { status, .. }) => (
            format!("The bucket {bucket} answers with an error"),
            format!("The provider refused with HTTP {status}. Its error is below."),
            Fix::run("journalctl -u posthold-backup"),
        ),
        S3(Unreadable(_)) => (
            format!("The bucket {bucket} answers in a way Posthold can't read"),
            "Its answer is below.".into(),
            Fix::run("journalctl -u posthold-backup"),
        ),
    }
}

/// A snapshot from the last night, here and in the bucket.
pub(super) fn check(cfg: &Config, _: &Stalwart, r: &mut Report) -> Result<()> {
    // Backups: a snapshot from the last night, here and in the bucket.
    if cfg.backup.is_off() {
        r.push(Level::Warn, "backup", "off; set `local = true` under [backup] or run `posthold backup setup`")
            .help("Backups are off", "Nothing is copied, so a lost disk or a mistake loses mail for good.")
            .fix(Fix::run("posthold backup setup"));
    } else {
        check_backups(cfg, r);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bucket_problems_by_kind() {
        use crate::{backup::BucketError, config::BackupTarget, s3::S3Error};
        let target = BackupTarget {
            endpoint: "https://fsn1.your-objectstorage.com".to_string().try_into().unwrap(),
            region: "fsn1".into(),
            bucket: "phbackup".to_string().try_into().unwrap(),
        };
        let refused = |status, code: &str| {
            BucketError::S3(S3Error::Refused { request: "S3 GET /phbackup?object-lock=".into(), status, code: code.into() })
        };
        let title = |e: BucketError| bucket_problem(&target, &e).0;
        assert_eq!(
            title(BucketError::S3(S3Error::Unreachable { request: "S3 GET".into(), error: "No route to host".into() })),
            "The bucket doesn't answer"
        );
        assert_eq!(title(refused(403, "InvalidAccessKeyId")), "The bucket phbackup refuses Posthold's key");
        assert_eq!(title(refused(403, "SignatureDoesNotMatch")), "The bucket phbackup refuses Posthold's key");
        assert_eq!(title(refused(404, "NoSuchBucket")), "The bucket phbackup is gone");
        assert_eq!(title(refused(400, "AuthorizationHeaderMalformed")), "The bucket phbackup is in another region");
        assert_eq!(title(refused(500, "InternalError")), "The bucket phbackup answers with an error");
        assert_eq!(title(BucketError::Keys("no such file".into())), "The bucket's keys are missing on this server");
        // What the admin runs: setup for anything a new endpoint, key or bucket fixes.
        assert_eq!(bucket_problem(&target, &refused(404, "NoSuchBucket")).2, Fix::run("posthold backup setup"));
        assert_eq!(bucket_problem(&target, &refused(500, "InternalError")).2, Fix::run("journalctl -u posthold-backup"));
    }
}
