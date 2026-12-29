//! rustic's storage for the off-site repository: an S3 bucket through OpenDAL,
//! with only the S3 service compiled in. rustic_backend's own OpenDAL backend
//! enables two dozen services Posthold never uses (Azure, Google Drive, FTP...),
//! most of the binary's size. Paths follow the restic layout, as there.

use crate::config::BackupTarget;
use bytes::Bytes;
use opendal::{
    ErrorKind as DalKind, Operator,
    layers::{RetryLayer, TimeoutLayer},
    options::{ListOptions, ReadOptions},
    services::S3,
};
use rustic_core::{ALL_FILE_TYPES, BytesList, ErrorKind, FileType, Id, ReadBackend, RusticError, RusticResult, WriteBackend};
use std::{sync::OnceLock, time::Duration};
use tokio::runtime::Runtime;

#[derive(Clone, Debug)]
pub struct S3Repo {
    op: opendal::blocking::Operator,
    location: String,
}

/// OpenDAL's blocking operator runs its requests on a tokio runtime.
fn runtime() -> &'static Runtime {
    static RUNTIME: OnceLock<Runtime> = OnceLock::new();
    RUNTIME.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime"))
}

fn err(what: &'static str, path: &str, e: opendal::Error) -> Box<RusticError> {
    RusticError::with_source(ErrorKind::Backend, what, e).attach_context("path", path.to_string())
}

impl S3Repo {
    pub fn new(target: &BackupTarget, root: &str, access_key_id: &str, secret_access_key: &str) -> RusticResult<Self> {
        // Without its service-registering constructor, OpenDAL needs its HTTP client installed.
        static HTTP: std::sync::Once = std::sync::Once::new();
        HTTP.call_once(opendal::install_default);
        let s3 = S3::default()
            .endpoint(&target.endpoint.to_string())
            .region(&target.region)
            .bucket(&target.bucket.to_string())
            .root(root)
            .access_key_id(access_key_id)
            .secret_access_key(secret_access_key)
            // Only the keys given here: no AWS environment, profile or instance metadata.
            .disable_config_load()
            .disable_ec2_metadata()
            // Object lock refuses uploads without a checksum; Content-MD5 is the
            // one every S3 implementation accepts.
            .checksum_algorithm("md5");
        let op = Operator::new(s3)
            .map_err(|e| err("Configuring the S3 bucket `{path}` failed.", &target.bucket.to_string(), e))?
            .layer(RetryLayer::new().with_max_times(5).with_jitter())
            // Listing and deleting take seconds; one pack upload can take minutes,
            // as long as rustic_backend's 10-minute request limit.
            .layer(TimeoutLayer::new().with_timeout(Duration::from_secs(120)).with_io_timeout(Duration::from_secs(600)));
        let _guard = runtime().enter();
        let op = opendal::blocking::Operator::new(op)
            .map_err(|e| err("Opening the S3 bucket `{path}` failed.", &target.bucket.to_string(), e))?;
        Ok(Self { op, location: format!("s3:{}/{}{root}", target.endpoint, target.bucket) })
    }

    /// The restic layout: `config`, `data/<2 hex>/<id>`, `<type>/<id>`.
    fn path(tpe: FileType, id: &Id) -> String {
        let hex = id.to_hex();
        match tpe {
            FileType::Config => "config".to_string(),
            FileType::Pack => format!("data/{}/{}", &hex[..2], &hex[..]),
            _ => format!("{}/{}", tpe.dirname(), &hex[..]),
        }
    }
}

impl ReadBackend for S3Repo {
    fn location(&self) -> String {
        self.location.clone()
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        if tpe == FileType::Config {
            return match self.op.stat("config") {
                Ok(meta) => Ok(vec![(Id::default(), u32::try_from(meta.content_length()).unwrap_or(u32::MAX))]),
                Err(e) if e.kind() == DalKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(err("Reading `{path}` failed.", "config", e)),
            };
        }
        let dir = format!("{}/", tpe.dirname());
        let mut found = Vec::new();
        for entry in self
            .op
            .lister_options(&dir, ListOptions { recursive: true, ..Default::default() })
            .map_err(|e| err("Listing `{path}` failed.", &dir, e))?
        {
            let entry = entry.map_err(|e| err("Listing `{path}` failed.", &dir, e))?;
            if !entry.metadata().is_file() {
                continue;
            }
            if let Some(id) = Id::parse_some(entry.name(), tpe) {
                let size = u32::try_from(entry.metadata().content_length()).map_err(|e| {
                    RusticError::with_source(ErrorKind::Backend, "`{path}` is too large for a repository file.", e)
                        .attach_context("path", entry.path().to_string())
                })?;
                found.push((id, size));
            }
        }
        Ok(found)
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        let path = Self::path(tpe, id);
        Ok(self.op.read(&path).map_err(|e| err("Reading `{path}` failed.", &path, e))?.to_bytes())
    }

    fn read_partial(&self, tpe: FileType, id: &Id, _cacheable: bool, offset: u32, length: u32) -> RusticResult<Bytes> {
        let path = Self::path(tpe, id);
        let range = u64::from(offset)..u64::from(offset) + u64::from(length);
        let options = ReadOptions { range: range.into(), ..Default::default() };
        Ok(self.op.read_options(&path, options).map_err(|e| err("Reading part of `{path}` failed.", &path, e))?.to_bytes())
    }

    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        Self::path(tpe, id)
    }
}

impl WriteBackend for S3Repo {
    /// S3 has no directories to create, but restic marks them with empty
    /// objects ending in `/`; rustic and restic read a bucket either way.
    fn create(&self) -> RusticResult<()> {
        for tpe in ALL_FILE_TYPES {
            let dir = format!("{}/", tpe.dirname());
            self.op.create_dir(&dir).map_err(|e| err("Creating `{path}` failed.", &dir, e))?;
        }
        Ok(())
    }

    fn write_bytes(&self, tpe: FileType, id: &Id, _cacheable: bool, content: BytesList) -> RusticResult<()> {
        let path = Self::path(tpe, id);
        self.op.write(&path, content.into_vec()).map_err(|e| err("Writing `{path}` failed.", &path, e))?;
        Ok(())
    }

    fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
        let path = Self::path(tpe, id);
        self.op.delete(&path).map_err(|e| err("Deleting `{path}` failed.", &path, e))
    }
}

#[cfg(test)]
mod tests {
    use super::S3Repo;
    use crate::config::BackupTarget;
    use rustic_core::{FileType, Id, ReadBackend};
    use std::{
        io::{Read, Write},
        net::TcpListener,
    };

    /// OpenDAL signs only with a crypto feature turned on; without it, it
    /// compiles and every request fails.
    #[test]
    fn requests_are_signed() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = BackupTarget {
            endpoint: format!("http://{}", listener.local_addr().unwrap()).try_into().unwrap(),
            region: "us-east-1".into(),
            bucket: "phbackup".to_string().try_into().unwrap(),
        };
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                let mut byte = [0];
                s.read_exact(&mut byte).unwrap();
                request.push(byte[0]);
            }
            s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").unwrap();
            String::from_utf8(request).unwrap().to_lowercase()
        });
        // An empty bucket has no `config`: a repository not created yet.
        let found = S3Repo::new(&target, "/posthold", "key", "secret").unwrap().list_with_size(FileType::Config);
        assert_eq!(found.unwrap(), []);
        let request = server.join().unwrap();
        assert!(request.starts_with("head /phbackup/posthold/config "), "{request}");
        assert!(request.contains("authorization: aws4-hmac-sha256 credential=key/"), "{request}");
    }

    #[test]
    fn restic_layout() {
        let hex = "03dc1178a63fd4e2d6a8bb1a2c4e8c7bdf9f2a3d6e0b7c1f5a4e3d2c1b0a9f8e";
        let id: Id = hex.parse().unwrap();
        assert_eq!(S3Repo::path(FileType::Config, &id), "config");
        assert_eq!(S3Repo::path(FileType::Pack, &id), format!("data/03/{hex}"));
        assert_eq!(S3Repo::path(FileType::Snapshot, &id), format!("snapshots/{hex}"));
    }
}
