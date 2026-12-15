//! macOS OS DNS configuration loader using `SCDynamicStore`
//! (`State:/Network/Global/DNS`), `/etc/resolver/*`, `/etc/hosts`, and
//! `/etc/resolv.conf` fallback.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use system_configuration::core_foundation::array::CFArray;
use system_configuration::core_foundation::base::{CFType, TCFType};
use system_configuration::core_foundation::dictionary::CFDictionary;
use system_configuration::core_foundation::number::CFNumber;
use system_configuration::core_foundation::string::CFString;
use system_configuration::dynamic_store::{SCDynamicStore, SCDynamicStoreBuilder};

use super::macos_resolver::{
    ParsedScDynamicStoreDns, RawScDynamicStoreDns, parse_macos_resolver_file,
    parse_sc_dynamic_store_dns, sort_domain_routes,
};
use super::resolv_conf::parse_resolv_conf;
use super::{ReloadOutcome, ReloadStamp, read_hosts_file_optional};
use crate::AioductError;
use crate::dns::config::{DnsConfig, DomainRoute, SystemConfigSnapshot, UnhandledOsPolicy};

const GLOBAL_DNS_KEY: &str = "State:/Network/Global/DNS";
const SERVICE_DNS_PATTERN: &str = "State:/Network/Service/.*/DNS";
const RESOLVER_DIR_PATH: &str = "/etc/resolver";
const RESOLV_CONF_PATH: &str = "/etc/resolv.conf";
const HOSTS_PATH: &str = "/etc/hosts";

pub(super) fn load_system_conf() -> Result<SystemConfigSnapshot, AioductError> {
    let mut config = DnsConfig::default();
    let mut unhandled_policy = UnhandledOsPolicy::default();

    if let Some(sc_dns) = read_sc_dynamic_store_dns() {
        config.name_servers = sc_dns.name_servers;
        config.search = sc_dns.search;
        unhandled_policy.macos_scoped_resolvers_detected = sc_dns.scoped_resolvers_detected;
    }

    config.domain_routes = load_macos_resolver_dir(Path::new(RESOLVER_DIR_PATH));

    if config.name_servers.is_empty() {
        unhandled_policy.macos_resolv_conf_fallback = true;
        match fs::read(RESOLV_CONF_PATH) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let parsed = parse_resolv_conf(&text);
                config.name_servers = parsed.name_servers;
                if config.search.is_empty() {
                    config.search = parsed.search;
                }
                config.options = parsed.options;
            }
            Err(err) if config.domain_routes.is_empty() => {
                return Err(AioductError::Io(err));
            }
            Err(err) => {
                unhandled_policy
                    .notes
                    .push(format!("failed to read {RESOLV_CONF_PATH}: {err}"));
            }
        }
    }

    let (hosts, hosts_note) = read_hosts_file_optional(Path::new(HOSTS_PATH));
    if let Some(note) = hosts_note {
        unhandled_policy.notes.push(note);
    }

    Ok(SystemConfigSnapshot {
        config,
        hosts,
        unhandled_policy,
    })
}

pub(super) fn reload_system_conf_if_changed(
    _prev_stamp: Option<&ReloadStamp>,
) -> Result<ReloadOutcome, AioductError> {
    let snapshot = load_system_conf()?;
    Ok(ReloadOutcome::Updated {
        snapshot: Box::new(snapshot),
        stamp: ReloadStamp::AlwaysRefresh,
    })
}

fn read_sc_dynamic_store_dns() -> Option<ParsedScDynamicStoreDns> {
    let store = SCDynamicStoreBuilder::new("aioduct-dns").build()?;
    let service_scoped_resolvers_detected = detect_scoped_service_resolvers(&store);

    let Some(global_plist) = store.get(GLOBAL_DNS_KEY) else {
        return Some(ParsedScDynamicStoreDns {
            scoped_resolvers_detected: service_scoped_resolvers_detected,
            ..ParsedScDynamicStoreDns::default()
        });
    };

    let Some(dict) = global_plist.downcast_into::<CFDictionary>() else {
        return Some(ParsedScDynamicStoreDns {
            scoped_resolvers_detected: service_scoped_resolvers_detected,
            ..ParsedScDynamicStoreDns::default()
        });
    };

    let raw = RawScDynamicStoreDns {
        server_addresses: cf_dict_string_array(&dict, "ServerAddresses"),
        server_port: cf_dict_port(&dict, "ServerPort"),
        search_domains: cf_dict_string_array(&dict, "SearchDomains"),
        domain_name: cf_dict_string(&dict, "DomainName"),
        global_supplemental_domains: cf_dict_string_array(&dict, "SupplementalMatchDomains"),
        service_scoped_resolvers_detected,
    };

    Some(parse_sc_dynamic_store_dns(&raw))
}

fn detect_scoped_service_resolvers(store: &SCDynamicStore) -> bool {
    let Some(keys) = store.get_keys(SERVICE_DNS_PATTERN) else {
        return false;
    };
    for key in keys.iter() {
        let Some(plist) = store.get((*key).clone()) else {
            continue;
        };
        let Some(dict) = plist.downcast_into::<CFDictionary>() else {
            continue;
        };
        if cf_dict_string_array(&dict, "SupplementalMatchDomains")
            .into_iter()
            .any(|entry| !entry.trim().is_empty())
        {
            return true;
        }
    }
    false
}

fn cf_dict_value(dict: &CFDictionary, key: &str) -> Option<CFType> {
    let cf_key = CFString::new(key);
    let raw_ptr = dict.find(cf_key.as_CFTypeRef())?;
    let ptr = *raw_ptr;
    if ptr.is_null() {
        return None;
    }
    // SAFETY: `dict` was obtained from `SCDynamicStore::get` as a CoreFoundation
    // property-list dictionary whose values are valid `CFTypeRef` objects alive
    // for the lifetime of `dict`. `wrap_under_get_rule` immediately retains the
    // object before `dict` can be released.
    Some(unsafe { CFType::wrap_under_get_rule(ptr) })
}

fn cf_dict_string(dict: &CFDictionary, key: &str) -> Option<String> {
    cf_dict_value(dict, key)?
        .downcast::<CFString>()
        .map(|value| value.to_string())
}

fn cf_dict_port(dict: &CFDictionary, key: &str) -> Option<u16> {
    let number = cf_dict_value(dict, key)?.downcast::<CFNumber>()?;
    let raw = number.to_i64()?;
    let port = u16::try_from(raw).ok()?;
    (port != 0).then_some(port)
}

fn cf_dict_string_array(dict: &CFDictionary, key: &str) -> Vec<String> {
    let Some(array) = cf_dict_value(dict, key).and_then(|value| value.downcast::<CFArray>()) else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(array.len().max(0) as usize);
    for item in array.iter() {
        let ptr = *item;
        if ptr.is_null() {
            continue;
        }
        // SAFETY: `array` is a CoreFoundation property-list array obtained from
        // `SCDynamicStore`; every non-null element is a valid `CFTypeRef` alive
        // for the lifetime of `array`, and `wrap_under_get_rule` retains it.
        let cf_type = unsafe { CFType::wrap_under_get_rule(ptr) };
        if let Some(cf_str) = cf_type.downcast::<CFString>() {
            out.push(cf_str.to_string());
        }
    }
    out
}

fn load_macos_resolver_dir(dir: &Path) -> Vec<DomainRoute> {
    let read_dir = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Vec::new(),
        Err(_) => return Vec::new(),
    };

    let mut entries: Vec<(String, PathBuf)> = Vec::new();
    for entry in read_dir.flatten() {
        let path = entry.path();
        let Some(name_os) = path.file_name() else {
            continue;
        };
        let Some(name) = name_os.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        if fs::metadata(&path).is_ok_and(|meta| meta.is_file()) {
            entries.push((name.to_owned(), path));
        }
    }

    // Sort by filename first so ties in `(search_order, domain)` are stable and
    // independent of filesystem directory traversal order.
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    let mut routes = Vec::new();
    for (filename, path) in entries {
        let Ok(bytes) = fs::read(&path) else {
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        if let Some(parsed) = parse_macos_resolver_file(&filename, &text)
            && !parsed.is_mdns
            && !parsed.route.name_servers.is_empty()
        {
            routes.push(parsed.route);
        }
    }

    sort_domain_routes(&mut routes);
    routes
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dns::config::NameServer;

    #[test]
    fn loads_and_sorts_resolver_directory_files_deterministically() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".DS_Store"), "nameserver 9.9.9.9\n").unwrap();
        fs::write(
            dir.path().join("z.internal"),
            "nameserver 10.0.0.2\nsearch_order 300\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("a.internal"),
            "nameserver 10.0.0.1\nport 8600\nsearch_order 100\n",
        )
        .unwrap();
        fs::write(dir.path().join("local"), "options mdns\n").unwrap();
        fs::create_dir(dir.path().join("subdir")).unwrap();

        let routes = load_macos_resolver_dir(dir.path());
        assert_eq!(routes.len(), 2);
        assert_eq!(routes[0].domain, "a.internal");
        assert_eq!(
            routes[0].name_servers,
            vec![NameServer::udp("10.0.0.1:8600".parse().unwrap())]
        );
        assert_eq!(routes[1].domain, "z.internal");
        assert_eq!(
            routes[1].name_servers,
            vec![NameServer::udp("10.0.0.2:53".parse().unwrap())]
        );
    }

    #[test]
    fn load_system_conf_macos_smoke() {
        let snapshot =
            super::super::load_system_conf().expect("macOS system DNS configuration should load");
        assert!(
            snapshot
                .config
                .name_servers
                .iter()
                .all(|ns| ns.addr.port() != 0)
        );
    }
}
