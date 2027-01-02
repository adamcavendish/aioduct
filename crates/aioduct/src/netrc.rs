use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::io;
use std::net::IpAddr;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::Arc;

use http::header::AUTHORIZATION;
use http::{HeaderMap, Uri};

use crate::redirect::{RedirectAuthContext, is_loopback_host};

/// A parsed .netrc file mapping machine names to credentials.
#[derive(Debug, Clone)]
pub struct Netrc {
    inner: Arc<NetrcInner>,
}

#[derive(Debug)]
struct NetrcInner {
    entries: HashMap<String, NetrcEntry>,
    default: Option<NetrcEntry>,
}

/// A single machine entry from a .netrc file.
#[derive(Debug, Clone, Default)]
struct NetrcEntry {
    login: String,
    password: String,
}

#[derive(Debug)]
struct NetrcToken {
    value: String,
    quoted: bool,
}

#[derive(Debug, Default)]
enum ActiveSection {
    #[default]
    None,
    Machine(String, NetrcEntry),
    Default(NetrcEntry),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpectedValue {
    Keyword,
    MachineName,
    Login,
    Password,
    IgnoreValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DefaultFallback {
    Allow,
    Suppress,
}

impl Netrc {
    /// Load the default netrc file (`~/.netrc` or `$NETRC`).
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_default() -> Result<Self, crate::error::AioductError> {
        let path = default_netrc_path()?;
        Self::load(&path)
    }

    /// Load a netrc file from a specific path.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load(path: &Path) -> Result<Self, crate::error::AioductError> {
        let content = std::fs::read_to_string(path)?;
        Ok(Self::parse(&content))
    }

    /// Parse netrc content from a string.
    pub fn parse(content: &str) -> Self {
        let mut entries = HashMap::new();
        let mut default = None;
        let mut section = ActiveSection::None;
        let mut expected = ExpectedValue::Keyword;
        let mut skipping_macdef = false;

        for raw_line in content.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if skipping_macdef {
                if line.bytes().all(|b| b.is_ascii_whitespace()) {
                    skipping_macdef = false;
                }
                continue;
            }

            let mut saw_macdef_on_line = false;
            for token in tokenize_netrc_line(line) {
                match expected {
                    ExpectedValue::MachineName => {
                        let normalized = normalize_host(&token.value);
                        if !normalized.is_empty() {
                            section = ActiveSection::Machine(normalized, NetrcEntry::default());
                        }
                        expected = ExpectedValue::Keyword;
                    }
                    ExpectedValue::Login => {
                        if let ActiveSection::Machine(_, entry) | ActiveSection::Default(entry) =
                            &mut section
                        {
                            entry.login = token.value;
                        }
                        expected = ExpectedValue::Keyword;
                    }
                    ExpectedValue::Password => {
                        if let ActiveSection::Machine(_, entry) | ActiveSection::Default(entry) =
                            &mut section
                        {
                            entry.password = token.value;
                        }
                        expected = ExpectedValue::Keyword;
                    }
                    ExpectedValue::IgnoreValue => {
                        expected = ExpectedValue::Keyword;
                    }
                    ExpectedValue::Keyword => {
                        if token.quoted {
                            continue;
                        }
                        match token.value.as_str() {
                            "machine" => {
                                flush_section(&mut section, &mut entries, &mut default);
                                expected = ExpectedValue::MachineName;
                            }
                            "default" => {
                                flush_section(&mut section, &mut entries, &mut default);
                                section = ActiveSection::Default(NetrcEntry::default());
                            }
                            "login" => {
                                expected = ExpectedValue::Login;
                            }
                            "password" | "passwd" => {
                                expected = ExpectedValue::Password;
                            }
                            "account" => {
                                expected = ExpectedValue::IgnoreValue;
                            }
                            "macdef" => {
                                expected = ExpectedValue::IgnoreValue;
                                saw_macdef_on_line = true;
                            }
                            _ => {}
                        }
                    }
                }
            }

            if saw_macdef_on_line {
                if expected == ExpectedValue::IgnoreValue {
                    expected = ExpectedValue::Keyword;
                }
                skipping_macdef = true;
            }
        }

        flush_section(&mut section, &mut entries, &mut default);

        Self {
            inner: Arc::new(NetrcInner { entries, default }),
        }
    }

    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn lookup(&self, host: &str) -> Option<(&str, &str)> {
        self.lookup_with_default(host, DefaultFallback::Allow)
    }

    fn lookup_with_default(&self, host: &str, fallback: DefaultFallback) -> Option<(&str, &str)> {
        let normalized = normalize_host(host);
        if !normalized.is_empty()
            && let Some(entry) = self.inner.entries.get(&normalized)
        {
            return Some((&entry.login, &entry.password));
        }
        if fallback == DefaultFallback::Allow
            && let Some(ref entry) = self.inner.default
        {
            return Some((&entry.login, &entry.password));
        }
        None
    }
}

fn normalize_host(host: &str) -> String {
    let trimmed = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    trimmed
        .parse::<IpAddr>()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|_| trimmed.to_ascii_lowercase())
}

fn flush_section(
    section: &mut ActiveSection,
    entries: &mut HashMap<String, NetrcEntry>,
    default: &mut Option<NetrcEntry>,
) {
    match std::mem::take(section) {
        ActiveSection::None => {}
        ActiveSection::Machine(machine, entry) => {
            if !machine.is_empty() {
                entries.entry(machine).or_insert(entry);
            }
        }
        ActiveSection::Default(entry) => {
            if default.is_none() {
                *default = Some(entry);
            }
        }
    }
}

fn tokenize_netrc_line(line: &str) -> Vec<NetrcToken> {
    let mut tokens = Vec::new();
    let mut chars = line.chars().peekable();

    while let Some(&ch) = chars.peek() {
        if ch.is_ascii_whitespace() {
            chars.next();
            continue;
        }
        if ch == '#' {
            break;
        }
        if ch == '"' {
            chars.next();
            let mut value = String::new();
            while let Some(c) = chars.next() {
                match c {
                    '"' => break,
                    '\\' => {
                        let Some(escaped) = chars.next() else {
                            break;
                        };
                        match escaped {
                            'n' => value.push('\n'),
                            'r' => value.push('\r'),
                            't' => value.push('\t'),
                            other => value.push(other),
                        }
                    }
                    other => value.push(other),
                }
            }
            tokens.push(NetrcToken {
                value,
                quoted: true,
            });
        } else {
            let mut value = String::new();
            while let Some(&c) = chars.peek() {
                if c.is_ascii_whitespace() {
                    break;
                }
                value.push(c);
                chars.next();
            }
            tokens.push(NetrcToken {
                value,
                quoted: false,
            });
        }
    }

    tokens
}

#[cfg(not(target_arch = "wasm32"))]
fn default_netrc_path() -> Result<PathBuf, io::Error> {
    if let Some(path) = std::env::var_os("NETRC") {
        return Ok(PathBuf::from(path));
    }

    let home = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?;

    let path = home.join(".netrc");
    if path.exists() {
        return Ok(path);
    }

    let alt_path = home.join("_netrc");
    if alt_path.exists() {
        return Ok(alt_path);
    }

    Ok(path)
}

impl Netrc {
    #[cfg(all(test, not(target_arch = "wasm32")))]
    fn apply(&self, headers: &mut HeaderMap, uri: &Uri) {
        self.apply_with_redirect_auth(headers, uri, RedirectAuthContext::default());
    }

    /// Apply matching `.netrc` credentials while honoring redirect security
    /// boundaries:
    ///
    /// - Never overwrites an existing `Authorization` header.
    /// - Never injects `.netrc` credentials (neither explicit `machine` nor
    ///   `default`) after an HTTPS-to-HTTP redirect downgrade, even to loopback.
    /// - Allows plaintext loopback HTTP only when the redirect chain has not
    ///   traversed a non-loopback host, preventing remote cleartext origins
    ///   from pivoting into local services with loopback `.netrc` credentials.
    /// - Suppresses `default` fallback credentials after a cross-origin
    ///   redirect so untrusted redirect targets cannot harvest default logins,
    ///   while still allowing an explicit `machine <host>` entry on a
    ///   non-downgraded target.
    pub(crate) fn apply_with_redirect_auth(
        &self,
        headers: &mut HeaderMap,
        uri: &Uri,
        redirect_auth: RedirectAuthContext,
    ) {
        if headers.contains_key(AUTHORIZATION) {
            return;
        }
        if redirect_auth.downgraded_from_https() {
            return;
        }

        let Some(scheme) = uri.scheme_str() else {
            return;
        };
        let is_https = scheme.eq_ignore_ascii_case("https");
        let is_http = scheme.eq_ignore_ascii_case("http");
        if !is_https && !is_http {
            return;
        }

        let host = uri.host().unwrap_or("");
        if host.is_empty() {
            return;
        }
        let is_loopback = is_loopback_host(host);

        //= references/rfc/rfc7617.txt#section-4
        //# Because Basic authentication involves the cleartext transmission of
        //# passwords, it SHOULD NOT be used (without enhancements such as HTTPS
        //# [RFC2818]) to protect sensitive or valuable information.
        if !is_https && (!is_loopback || redirect_auth.left_loopback()) {
            return;
        }

        //= references/rfc/rfc9110.txt#section-11.6.2
        //# The "Authorization" header field allows a user agent to authenticate
        //# itself with an origin server -- usually, but not necessarily, after
        //# receiving a 401 (Unauthorized) response.  Its value consists of
        //# credentials containing the authentication information of the user
        //# agent for the realm of the resource being requested.
        let fallback = if redirect_auth.crossed_origin() {
            DefaultFallback::Suppress
        } else {
            DefaultFallback::Allow
        };
        if let Some((login, password)) = self.lookup_with_default(host, fallback)
            && let Ok(val) = crate::proxy_credential::basic_auth_header_value(login, password)
        {
            headers.insert(AUTHORIZATION, val);
        }
    }
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use crate::proxy_credential::basic_auth_header_value;

    #[test]
    fn parse_simple_netrc() {
        let netrc = Netrc::parse(
            "machine example.com login user1 password pass1\n\
             machine api.test.io login user2 password pass2\n",
        );
        assert_eq!(netrc.lookup("example.com"), Some(("user1", "pass1")));
        assert_eq!(netrc.lookup("api.test.io"), Some(("user2", "pass2")));
        assert_eq!(netrc.lookup("unknown.com"), None);
    }

    #[test]
    fn parse_with_default() {
        let netrc = Netrc::parse(
            "machine specific.com login alice password secret\n\
             default login anon password anon\n",
        );
        assert_eq!(netrc.lookup("specific.com"), Some(("alice", "secret")));
        assert_eq!(netrc.lookup("anything.else"), Some(("anon", "anon")));
    }

    #[test]
    fn parse_multiline_format() {
        let netrc = Netrc::parse("machine host.example.com\n  login myuser\n  password mypass\n");
        assert_eq!(netrc.lookup("host.example.com"), Some(("myuser", "mypass")));
    }

    #[test]
    fn empty_netrc() {
        let netrc = Netrc::parse("");
        assert_eq!(netrc.lookup("any"), None);
    }

    #[test]
    fn comments_and_extra_whitespace() {
        let netrc = Netrc::parse("  machine   example.com   login   user1   password   pass1  \n");
        assert_eq!(netrc.lookup("example.com"), Some(("user1", "pass1")));
    }

    #[test]
    fn passwd_keyword() {
        let netrc = Netrc::parse("machine example.com login user1 passwd pass1\n");
        assert_eq!(netrc.lookup("example.com"), Some(("user1", "pass1")));
    }

    #[test]
    fn account_and_macdef_skipped() {
        let netrc = Netrc::parse(
            "machine example.com login user1 account acct1 macdef init password pass1\n",
        );
        assert_eq!(netrc.lookup("example.com"), Some(("user1", "pass1")));
    }

    #[test]
    fn missing_login_defaults_to_empty() {
        let netrc = Netrc::parse("machine example.com password pass1\n");
        assert_eq!(netrc.lookup("example.com"), Some(("", "pass1")));
    }

    #[test]
    fn missing_password_defaults_to_empty() {
        let netrc = Netrc::parse("machine example.com login user1\n");
        assert_eq!(netrc.lookup("example.com"), Some(("user1", "")));
    }

    #[test]
    fn multiple_machines_with_default_fallback() {
        let netrc = Netrc::parse(
            "machine a.com login a password pa\n\
             machine b.com login b password pb\n\
             default login d password pd\n",
        );
        assert_eq!(netrc.lookup("a.com"), Some(("a", "pa")));
        assert_eq!(netrc.lookup("b.com"), Some(("b", "pb")));
        assert_eq!(netrc.lookup("c.com"), Some(("d", "pd")));
    }

    #[test]
    fn truncated_machine_at_end() {
        let netrc = Netrc::parse("machine");
        assert_eq!(netrc.lookup("anything"), None);
    }

    #[test]
    fn unknown_tokens_skipped() {
        let netrc =
            Netrc::parse("machine example.com login user1 unknown_key val password pass1\n");
        assert_eq!(netrc.lookup("example.com"), Some(("user1", "pass1")));
    }

    //= references/rfc/rfc9110.txt#section-11.6.2
    //= type=test
    //# The "Authorization" header field allows a user agent to authenticate
    //# itself with an origin server -- usually, but not necessarily, after
    //# receiving a 401 (Unauthorized) response.  Its value consists of
    //# credentials containing the authentication information of the user
    //# agent for the realm of the resource being requested.
    #[test]
    fn netrc_sets_basic_auth() {
        use http::Uri;
        let netrc = Netrc::parse("machine api.example.com login myuser password mypass\n");

        let uri: Uri = "https://api.example.com/path".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);

        let auth = req
            .headers()
            .get("authorization")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(auth.starts_with("Basic "));
    }

    #[test]
    fn netrc_skips_when_auth_present() {
        use http::Uri;
        let netrc = Netrc::parse("machine api.example.com login myuser password mypass\n");

        let uri: Uri = "https://api.example.com/path".parse().unwrap();
        let mut req = http::Request::builder()
            .uri(&uri)
            .header("authorization", "Bearer existing")
            .body(())
            .unwrap();
        netrc.apply(req.headers_mut(), &uri);

        assert_eq!(
            req.headers()
                .get("authorization")
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer existing"
        );
    }

    #[test]
    fn netrc_no_match() {
        use http::Uri;
        let netrc = Netrc::parse("machine other.com login user password pass\n");

        let uri: Uri = "https://api.example.com/path".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);

        assert!(req.headers().get("authorization").is_none());
    }

    #[test]
    fn load_nonexistent_file_errors() {
        let err = Netrc::load(std::path::Path::new("/nonexistent/path/.netrc")).unwrap_err();
        assert!(matches!(
            err,
            crate::error::AioductError::Io(ref io_err) if io_err.kind() == io::ErrorKind::NotFound
        ));
    }

    #[test]
    fn debug_impl() {
        let netrc = Netrc::parse("machine a.com login u password p\n");
        let dbg = format!("{netrc:?}");
        assert!(dbg.contains("Netrc"));
    }

    #[test]
    fn login_token_at_end() {
        let netrc = Netrc::parse("machine example.com login");
        assert_eq!(netrc.lookup("example.com"), Some(("", "")));
    }

    #[test]
    fn password_token_at_end() {
        let netrc = Netrc::parse("machine example.com password");
        assert_eq!(netrc.lookup("example.com"), Some(("", "")));
    }

    #[test]
    fn account_token_at_end() {
        let netrc = Netrc::parse("machine example.com login u account");
        assert_eq!(netrc.lookup("example.com"), Some(("u", "")));
    }

    #[test]
    fn default_only() {
        let netrc = Netrc::parse("default login anon password anon");
        assert_eq!(netrc.lookup("any.host"), Some(("anon", "anon")));
    }

    #[test]
    fn default_without_login_password() {
        let netrc = Netrc::parse("default");
        assert_eq!(netrc.lookup("any.host"), Some(("", "")));
    }

    #[test]
    fn multiple_defaults_first_wins() {
        let netrc =
            Netrc::parse("default login first password p1\ndefault login second password p2");
        assert_eq!(netrc.lookup("any.host"), Some(("first", "p1")));
    }

    #[test]
    fn credentials_uri_without_host() {
        use http::Uri;
        let netrc = Netrc::parse("default login u password p\n");

        let uri: Uri = "/relative/path".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);
        // No scheme means not secure, and empty host is not loopback
        assert!(!req.headers().contains_key("authorization"));
    }

    #[test]
    fn top_level_unknown_tokens_skipped() {
        let netrc = Netrc::parse("garbage foo machine example.com login u password p\n");
        assert_eq!(netrc.lookup("example.com"), Some(("u", "p")));
    }

    #[test]
    fn load_from_file_succeeds() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test_netrc");
        std::fs::write(
            &path,
            "machine file.example.com login fuser password fpass\n",
        )
        .unwrap();
        let netrc = Netrc::load(&path).unwrap();
        assert_eq!(netrc.lookup("file.example.com"), Some(("fuser", "fpass")));
    }

    #[test]
    fn credentials_from_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test_netrc_mw");
        std::fs::write(
            &path,
            "machine netrc.example.com login mwuser password mwpass\n",
        )
        .unwrap();
        let netrc = Netrc::load(&path).unwrap();
        let uri: http::Uri = "https://netrc.example.com/test".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);
        assert!(req.headers().contains_key("authorization"));
    }

    #[test]
    fn default_netrc_path_via_env() {
        const CHILD: &str = "AIODUCT_TEST_NETRC_CASE";
        if let Ok(case) = std::env::var(CHILD) {
            let home = PathBuf::from(std::env::var_os("HOME").unwrap());
            let expected = match case.as_str() {
                "override" => "custom",
                "alternate" => "_netrc",
                "home" | "missing" => ".netrc",
                _ => panic!("unexpected netrc case"),
            };
            assert_eq!(default_netrc_path().unwrap(), home.join(expected));
            if case != "missing" {
                let netrc = Netrc::load_default().unwrap();
                assert_eq!(netrc.lookup("example.com"), Some(("user", "pass")));
                let uri: Uri = "https://example.com/test".parse().unwrap();
                let mut headers = HeaderMap::new();
                netrc.apply(&mut headers, &uri);
                assert!(headers.contains_key(AUTHORIZATION));
            }
            return;
        }

        // Exercise the real environment lookup without changing the test runner's HOME.
        let dir = tempfile::tempdir().unwrap();
        for (case, file) in [
            ("missing", None),
            ("alternate", Some("_netrc")),
            ("home", Some(".netrc")),
            ("override", Some("custom")),
        ] {
            let mut command = std::process::Command::new(std::env::current_exe().unwrap());
            command
                .args([
                    "--exact",
                    "netrc::tests::default_netrc_path_via_env",
                    "--nocapture",
                ])
                .env(CHILD, case)
                .env("HOME", dir.path())
                .env_remove("NETRC");
            // Leave earlier files in place to check precedence.
            if let Some(file) = file {
                let path = dir.path().join(file);
                std::fs::write(&path, "machine example.com login user password pass\n").unwrap();
                if case == "override" {
                    command.env("NETRC", &path);
                }
            }
            assert!(command.status().unwrap().success(), "{case}");
        }
    }

    //= references/rfc/rfc7617.txt#section-4
    //= type=test
    //# Because Basic authentication involves the cleartext transmission of
    //# passwords, it SHOULD NOT be used (without enhancements such as HTTPS
    //# [RFC2818]) to protect sensitive or valuable information.
    #[test]
    fn credentials_rejects_plaintext_http() {
        use http::Uri;
        let netrc = Netrc::parse("machine api.example.com login myuser password mypass\n");

        let uri: Uri = "http://api.example.com/path".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);
        assert!(!req.headers().contains_key("authorization"));
    }

    #[test]
    fn credentials_allows_localhost_http() {
        use http::Uri;
        let netrc = Netrc::parse("machine localhost login localuser password localpass\n");

        let uri: Uri = "http://localhost:8080/path".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);
        assert!(req.headers().contains_key("authorization"));
    }

    #[test]
    fn credentials_allows_127_0_0_1_http() {
        use http::Uri;
        let netrc = Netrc::parse("machine 127.0.0.1 login localuser password localpass\n");

        let uri: Uri = "http://127.0.0.1:3000/path".parse().unwrap();
        let mut req = http::Request::builder().uri(&uri).body(()).unwrap();
        netrc.apply(req.headers_mut(), &uri);
        assert!(req.headers().contains_key("authorization"));
    }

    #[test]
    fn hash_comments_are_ignored() {
        let netrc = Netrc::parse(
            "# machine fake.com login bad password bad\n\
             \t# default login evil password evil\n\
             machine real.com login alice password p#ss # inline comment\n\
             machine quoted.com login \"#user\" password \"#pass\" # trailing\n",
        );
        assert_eq!(netrc.lookup("fake.com"), None);
        assert_eq!(netrc.lookup("unknown.com"), None);
        assert_eq!(netrc.lookup("real.com"), Some(("alice", "p#ss")));
        assert_eq!(netrc.lookup("quoted.com"), Some(("#user", "#pass")));
    }

    #[test]
    fn quoted_strings_and_escapes_are_parsed() {
        let netrc = Netrc::parse(
            "machine example.com login \"alice smith\" password \"p@ss \\\"word\\\" \\\\ \\t\\n\\r\"\n\
             machine empty.com login \"\" password \"\"\n\
             machine kw.com login \"machine\" password \"default\"\n",
        );
        assert_eq!(
            netrc.lookup("example.com"),
            Some(("alice smith", "p@ss \"word\" \\ \t\n\r"))
        );
        assert_eq!(netrc.lookup("empty.com"), Some(("", "")));
        assert_eq!(netrc.lookup("kw.com"), Some(("machine", "default")));
    }

    #[test]
    fn macdef_body_skipped_through_blank_line() {
        let netrc = Netrc::parse(
            "machine first.com\n\
               login alice\n\
               password secret\n\
               macdef init\n\
                 machine bogus.com login bad password bad\n\
                 default login evil password evil\n\
                 password overwritten\n\
             \n\
             machine second.com\r\n\
               login bob\r\n\
               password bobpass\r\n\
               macdef cleanup\r\n\
                 machine bogus2.com login x password y\r\n\
             \r\n\
             machine third.com login carol password carolpass\n",
        );
        assert_eq!(netrc.lookup("first.com"), Some(("alice", "secret")));
        assert_eq!(netrc.lookup("bogus.com"), None);
        assert_eq!(netrc.lookup("bogus2.com"), None);
        assert_eq!(netrc.lookup("unknown.com"), None);
        assert_eq!(netrc.lookup("second.com"), Some(("bob", "bobpass")));
        assert_eq!(netrc.lookup("third.com"), Some(("carol", "carolpass")));
    }

    #[test]
    fn duplicate_machine_first_wins_and_machine_beats_default() {
        let netrc = Netrc::parse(
            "default login fallback password fpass\n\
             machine example.com login first password p1\n\
             machine example.com login second password p2\n",
        );
        assert_eq!(netrc.lookup("example.com"), Some(("first", "p1")));
        assert_eq!(netrc.lookup("other.com"), Some(("fallback", "fpass")));
    }

    #[test]
    fn host_lookup_is_case_insensitive_and_handles_ipv6_brackets() {
        let netrc = Netrc::parse(
            "machine API.Example.COM login alice password secret\n\
             machine ::1 login v6user password v6pass\n\
             machine [2001:db8::1] login bracketed password bpass\n\
             machine \"\" login ignored password ignored\n",
        );
        assert_eq!(netrc.lookup("api.example.com"), Some(("alice", "secret")));
        assert_eq!(netrc.lookup("API.EXAMPLE.COM"), Some(("alice", "secret")));
        assert_eq!(netrc.lookup("::1"), Some(("v6user", "v6pass")));
        assert_eq!(netrc.lookup("[::1]"), Some(("v6user", "v6pass")));
        assert_eq!(netrc.lookup("2001:db8::1"), Some(("bracketed", "bpass")));
        assert_eq!(netrc.lookup("[2001:db8::1]"), Some(("bracketed", "bpass")));
        assert_eq!(netrc.lookup(""), None);

        let uri: Uri = "http://[::1]:8080/path".parse().unwrap();
        let mut headers = HeaderMap::new();
        netrc.apply(&mut headers, &uri);
        assert!(headers.contains_key(AUTHORIZATION));

        let local_netrc = Netrc::parse("machine localhost login u password p\n");
        let uri_upper: Uri = "http://LOCALHOST:8080/path".parse().unwrap();
        let mut headers_upper = HeaderMap::new();
        local_netrc.apply(&mut headers_upper, &uri_upper);
        assert!(headers_upper.contains_key(AUTHORIZATION));
    }

    #[test]
    fn malformed_unicode_and_control_inputs_never_panic() {
        for input in [
            "machine example.com login \"unterminated",
            "machine example.com login \"trailing\\",
            "machine \u{0000}\u{0007} login 日本語 password 🔑\"unclosed\n",
            "macdef\n  machine fake login a password b",
            "macdef init\n  no blank line at eof",
            "\"\" \"\" \"\"",
            "###\r\n\r\n",
        ] {
            let _ = Netrc::parse(input);
        }
    }

    #[test]
    fn netrc_apply_enforces_rfc7617_colon_ctl_and_utf8_encoding() {
        let pound = String::from_utf8(vec![b'1', b'2', b'3', 0xC2, 0xA3]).unwrap();
        let netrc = Netrc::parse(&format!(
            "machine utf8.example login test password {pound}\n\
             machine colon-user.example login bad:user password ok\n\
             machine colon-secret.example login gooduser password a:b:c\n\
             machine ctl-secret.example login gooduser password \"line1\\nline2\"\n\
             machine ctl-user.example login \"bad\\tuser\" password ok\n"
        ));

        // RFC 7617 Section 2.1 UTF-8 test vector + sensitive marking.
        let utf8_uri: Uri = "https://utf8.example/path".parse().unwrap();
        let mut headers = HeaderMap::new();
        netrc.apply(&mut headers, &utf8_uri);
        let auth = headers.get(AUTHORIZATION).unwrap();
        assert_eq!(auth.to_str().unwrap(), "Basic dGVzdDoxMjPCow==");
        assert!(auth.is_sensitive());

        // Colon in password is valid.
        let colon_secret_uri: Uri = "https://colon-secret.example/path".parse().unwrap();
        let mut headers = HeaderMap::new();
        netrc.apply(&mut headers, &colon_secret_uri);
        assert_eq!(
            headers.get(AUTHORIZATION).unwrap().to_str().unwrap(),
            "Basic Z29vZHVzZXI6YTpiOmM="
        );

        // Colon in login or CTL in login/password must never emit an invalid Basic header.
        for host in [
            "https://colon-user.example/path",
            "https://ctl-secret.example/path",
            "https://ctl-user.example/path",
        ] {
            let uri: Uri = host.parse().unwrap();
            let mut headers = HeaderMap::new();
            netrc.apply(&mut headers, &uri);
            assert!(
                !headers.contains_key(AUTHORIZATION),
                "invalid RFC 7617 credentials should not emit Authorization for {host}"
            );
        }
    }

    #[test]
    fn netrc_canonicalizes_ipv6_and_mixed_case_schemes() {
        let netrc = Netrc::parse(
            "machine [2001:0DB8:0:0:0:0:0:1] login v6user password v6sec\n\
             machine ::1 login loopuser password loopsec\n\
             machine localhost login localuser password localsec\n",
        );

        let compressed_v6: Uri = "HTTPS://[2001:db8::1]:8443/path".parse().unwrap();
        let mut headers = HeaderMap::new();
        netrc.apply(&mut headers, &compressed_v6);
        assert!(headers.contains_key(AUTHORIZATION));

        let expanded_loopback: Uri = "http://[0:0:0:0:0:0:0:1]:8080/path".parse().unwrap();
        let mut headers = HeaderMap::new();
        netrc.apply(&mut headers, &expanded_loopback);
        assert!(headers.contains_key(AUTHORIZATION));

        // Non-HTTP(S) scheme must never receive HTTP Basic credentials even on localhost.
        let ftp_uri: Uri = "ftp://localhost/file".parse().unwrap();
        let mut headers = HeaderMap::new();
        netrc.apply(&mut headers, &ftp_uri);
        assert!(!headers.contains_key(AUTHORIZATION));
    }

    #[test]
    fn netrc_redirect_auth_suppresses_default_cross_origin_and_blocks_https_downgrade() {
        let netrc = Netrc::parse(
            "machine origin.example login orig password opass\n\
             machine target.example login targ password tpass\n\
             machine 127.0.0.1 login local password lpass\n\
             default login def password dpass\n",
        );

        let expected_def = basic_auth_header_value("def", "dpass").unwrap();
        let expected_targ = basic_auth_header_value("targ", "tpass").unwrap();
        let expected_local = basic_auth_header_value("local", "lpass").unwrap();

        // 1. Initial hop allows default fallback on HTTPS and loopback HTTP.
        for raw in ["https://unlisted.example/a", "http://localhost:8080/a"] {
            let uri: Uri = raw.parse().unwrap();
            let mut headers = HeaderMap::new();
            netrc.apply_with_redirect_auth(&mut headers, &uri, RedirectAuthContext::default());
            assert_eq!(headers.get(AUTHORIZATION), Some(&expected_def), "{raw}");
        }

        // 2. Non-downgraded cross-origin HTTPS->HTTPS redirect suppresses default
        //    but still injects an explicit machine entry for the destination.
        let mut cross_https = RedirectAuthContext::default();
        cross_https.record_hop(
            &"https://origin.example/a".parse().unwrap(),
            &"https://target.example/b".parse().unwrap(),
        );
        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"https://target.example/b".parse().unwrap(),
            cross_https,
        );
        assert_eq!(headers.get(AUTHORIZATION), Some(&expected_targ));

        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"https://unlisted.example/b".parse().unwrap(),
            cross_https,
        );
        assert!(!headers.contains_key(AUTHORIZATION));

        // 3. Non-downgraded cross-origin HTTP->HTTP loopback redirect suppresses
        //    default while allowing an explicit loopback machine entry.
        let mut cross_loopback = RedirectAuthContext::default();
        cross_loopback.record_hop(
            &"http://localhost:8080/a".parse().unwrap(),
            &"http://127.0.0.1:8081/b".parse().unwrap(),
        );
        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"http://127.0.0.1:8081/b".parse().unwrap(),
            cross_loopback,
        );
        assert_eq!(headers.get(AUTHORIZATION), Some(&expected_local));

        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"http://localhost:8081/b".parse().unwrap(),
            cross_loopback,
        );
        assert!(!headers.contains_key(AUTHORIZATION));

        // 4. HTTPS->HTTP downgrade suppresses ALL netrc injection (even explicit
        //    machine 127.0.0.1 on loopback) and stays sticky on a later HTTPS hop.
        let mut downgraded = RedirectAuthContext::default();
        downgraded.record_hop(
            &"https://origin.example/a".parse().unwrap(),
            &"http://127.0.0.1:8080/b".parse().unwrap(),
        );
        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"http://127.0.0.1:8080/b".parse().unwrap(),
            downgraded,
        );
        assert!(!headers.contains_key(AUTHORIZATION));

        downgraded.record_hop(
            &"http://127.0.0.1:8080/b".parse().unwrap(),
            &"https://target.example/c".parse().unwrap(),
        );
        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"https://target.example/c".parse().unwrap(),
            downgraded,
        );
        assert!(!headers.contains_key(AUTHORIZATION));

        // 5. Remote plaintext HTTP -> loopback HTTP blocks even explicit loopback
        //    machine credentials (direct or bounced via a remote origin).
        let mut remote_to_loopback = RedirectAuthContext::default();
        remote_to_loopback.record_hop(
            &"http://evil.example/start".parse().unwrap(),
            &"http://127.0.0.1:8080/admin".parse().unwrap(),
        );
        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"http://127.0.0.1:8080/admin".parse().unwrap(),
            remote_to_loopback,
        );
        assert!(!headers.contains_key(AUTHORIZATION));

        // 6. Remote HTTP -> HTTPS upgrade still allows an explicit machine entry
        //    over HTTPS while keeping default credentials suppressed.
        let mut http_to_https = RedirectAuthContext::default();
        http_to_https.record_hop(
            &"http://target.example/start".parse().unwrap(),
            &"https://target.example/secure".parse().unwrap(),
        );
        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"https://target.example/secure".parse().unwrap(),
            http_to_https,
        );
        assert_eq!(headers.get(AUTHORIZATION), Some(&expected_targ));

        let mut headers = HeaderMap::new();
        netrc.apply_with_redirect_auth(
            &mut headers,
            &"https://unlisted.example/secure".parse().unwrap(),
            http_to_https,
        );
        assert!(!headers.contains_key(AUTHORIZATION));
    }
}
