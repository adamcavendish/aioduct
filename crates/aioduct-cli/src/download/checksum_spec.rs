#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChecksumAlgorithm {
    Sha256,
}

impl ChecksumAlgorithm {
    pub fn label(self) -> &'static str {
        match self {
            Self::Sha256 => "sha-256",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumSpec {
    pub(super) algorithm: ChecksumAlgorithm,
    pub(super) expected_hex: String,
}

impl ChecksumSpec {
    pub fn algorithm(&self) -> ChecksumAlgorithm {
        self.algorithm
    }

    pub fn expected_hex(&self) -> &str {
        &self.expected_hex
    }

    pub fn algorithm_label(&self) -> &'static str {
        self.algorithm.label()
    }

    pub fn pending_label(&self) -> String {
        format!("{} pending", self.algorithm_label())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChecksumReport {
    pub algorithm: ChecksumAlgorithm,
    pub expected_hex: String,
    pub actual_hex: String,
    pub verified: bool,
}

impl ChecksumReport {
    pub fn status_label(&self) -> String {
        if self.verified {
            format!("{} verified", self.algorithm.label())
        } else {
            format!("{} mismatch", self.algorithm.label())
        }
    }

    pub fn summary(&self) -> String {
        if self.verified {
            format!("checksum verified ({})", self.algorithm.label())
        } else {
            format!(
                "checksum mismatch ({}): expected {}, got {}",
                self.algorithm.label(),
                short_digest(&self.expected_hex),
                short_digest(&self.actual_hex)
            )
        }
    }
}

pub fn parse(value: &str) -> Result<ChecksumSpec, String> {
    let (algorithm, digest) = value
        .split_once('=')
        .ok_or_else(|| "checksum must be TYPE=DIGEST, for example sha-256=abcdef...".to_string())?;
    let algorithm = match algorithm.trim().to_ascii_lowercase().as_str() {
        "sha-256" | "sha256" => ChecksumAlgorithm::Sha256,
        other => {
            return Err(format!(
                "unsupported checksum type '{other}' (supported: sha-256)"
            ));
        }
    };

    let expected_hex = digest.trim().to_ascii_lowercase();
    let expected_len = match algorithm {
        ChecksumAlgorithm::Sha256 => 64,
    };
    if expected_hex.len() != expected_len {
        return Err(format!(
            "{} checksum must be {expected_len} hex characters",
            algorithm.label()
        ));
    }
    hex::decode(&expected_hex)
        .map_err(|e| format!("{} checksum is not valid hex: {e}", algorithm.label()))?;

    Ok(ChecksumSpec {
        algorithm,
        expected_hex,
    })
}

fn short_digest(digest: &str) -> String {
    if digest.chars().count() <= 16 {
        digest.to_string()
    } else {
        let prefix: String = digest.chars().take(16).collect();
        format!("{prefix}...")
    }
}
