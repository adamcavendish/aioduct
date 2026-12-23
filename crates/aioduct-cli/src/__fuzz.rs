//! Internal fuzzing seam for pure, zero-TLS, zero-tokio CLI parsers.
//!
//! Every `use crate::...` re-export here must stay free of `aioduct`, `tokio`,
//! TLS, and TUI dependencies and is audited automatically by
//! `xtask/src/fuzz/workflow_paths.rs` against `.github/workflows/fuzz.yml`.

pub mod bitfield {
    pub use crate::download::piece::bitfield::{BitfieldMan, MAX_BITFIELD_BYTES};
}

pub mod checksum_spec {
    pub use crate::download::checksum_spec::{
        ChecksumAlgorithm, ChecksumReport, ChecksumSpec, parse,
    };
}

pub mod control_file_format {
    pub use crate::download::control_file_format::{
        CONTROL_FILE_VERSION, ControlFile, ControlFileValidationError,
    };
}

pub mod filename {
    pub use crate::download::filename::{
        from_url, from_url_and_headers, sanitize_file_name, sanitize_relative_path,
    };
}

pub mod webdav_xml {
    pub use crate::download::webdav_xml::{
        DavEntry, is_self_reference, parse_multistatus, resolve_href,
    };
}
