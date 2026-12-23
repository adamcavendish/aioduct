use std::path::Path;
use std::sync::{Arc, Mutex};

use sha2::{Digest, Sha256};
use tokio::io::AsyncReadExt;

pub use super::checksum_spec::{ChecksumAlgorithm, ChecksumReport, ChecksumSpec, parse};

#[derive(Debug, thiserror::Error)]
pub enum ChecksumError {
    #[error("checksum read error: {0}")]
    Io(#[from] std::io::Error),
    #[error("{}", .0.summary())]
    Mismatch(ChecksumReport),
}

pub type SharedChecksumStatus = Arc<Mutex<String>>;

pub fn shared_status(spec: Option<&ChecksumSpec>) -> SharedChecksumStatus {
    Arc::new(Mutex::new(
        spec.map(ChecksumSpec::pending_label)
            .unwrap_or_else(|| "not configured".to_string()),
    ))
}

pub fn read_status(status: &SharedChecksumStatus) -> String {
    status.lock().unwrap().clone()
}

pub fn set_status(status: &SharedChecksumStatus, value: impl Into<String>) {
    *status.lock().unwrap() = value.into();
}

pub async fn verify_file(
    path: &Path,
    spec: &ChecksumSpec,
) -> Result<ChecksumReport, ChecksumError> {
    let actual_hex = match spec.algorithm {
        ChecksumAlgorithm::Sha256 => sha256_file(path).await?,
    };
    let verified = actual_hex.eq_ignore_ascii_case(&spec.expected_hex);
    let report = ChecksumReport {
        algorithm: spec.algorithm,
        expected_hex: spec.expected_hex.clone(),
        actual_hex,
        verified,
    };

    if report.verified {
        Ok(report)
    } else {
        Err(ChecksumError::Mismatch(report))
    }
}

async fn sha256_file(path: &Path) -> Result<String, std::io::Error> {
    let mut file = tokio::fs::File::open(path).await?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let read = file.read(&mut buf).await?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sha256_checksum() {
        let spec =
            parse("sha-256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
                .unwrap();
        assert_eq!(spec.algorithm_label(), "sha-256");
        assert_eq!(spec.pending_label(), "sha-256 pending");
    }

    #[test]
    fn rejects_bad_checksum_shape() {
        assert!(parse("md5=abc").unwrap_err().contains("unsupported"));
        assert!(parse("sha-256=abc").unwrap_err().contains("64 hex"));
        assert!(
            parse("sha-256=zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz")
                .unwrap_err()
                .contains("valid hex")
        );
    }

    #[tokio::test]
    async fn verifies_sha256_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.bin");
        tokio::fs::write(&path, b"").await.unwrap();
        let spec = parse("sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap();
        let report = verify_file(&path, &spec).await.unwrap();
        assert!(report.verified);
        assert_eq!(report.status_label(), "sha-256 verified");
    }

    #[tokio::test]
    async fn reports_sha256_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("data.bin");
        tokio::fs::write(&path, b"hello").await.unwrap();
        let spec = parse("sha256=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
            .unwrap();
        let err = verify_file(&path, &spec).await.unwrap_err();
        match err {
            ChecksumError::Mismatch(report) => {
                assert!(!report.verified);
                assert_eq!(report.status_label(), "sha-256 mismatch");
                let err = ChecksumError::Mismatch(report.clone());
                assert_eq!(err.to_string(), report.summary());
                assert!(std::error::Error::source(&err).is_none());
            }
            ChecksumError::Io(_) => panic!("expected mismatch"),
        }

        let io_err = ChecksumError::from(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing file",
        ));
        assert!(io_err.to_string().contains("checksum read error"));
        assert!(std::error::Error::source(&io_err).is_some());
    }
}
