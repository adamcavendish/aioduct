//! Internal DNS wire codec, positive/negative cache, configuration, hosts
//! table, server health tracker, Sans-IO exchange state machine, and
//! cross-platform system DNS configuration readers.

pub(crate) mod cache;
pub(crate) mod config;
pub(crate) mod hosts;
pub(crate) mod machine;
pub(crate) mod servers;
pub(crate) mod system_conf;
pub(crate) mod wire;
