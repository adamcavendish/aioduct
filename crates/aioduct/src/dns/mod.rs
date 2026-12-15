//! Internal DNS wire codec, positive/negative cache, configuration, hosts
//! table, and cross-platform system DNS configuration readers.

pub(crate) mod cache;
pub(crate) mod config;
pub(crate) mod hosts;
pub(crate) mod system_conf;
pub(crate) mod wire;
