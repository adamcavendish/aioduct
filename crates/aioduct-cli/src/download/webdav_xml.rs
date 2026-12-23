use quick_xml::Reader;
use quick_xml::events::{BytesRef, Event};

pub struct DavEntry {
    pub href: String,
    pub is_collection: bool,
    pub content_length: Option<u64>,
}

/// Parses a WebDAV `207 Multi-Status` XML body into entries resolved against `base_url`.
///
/// Returns any complete entries parsed before the first fatal XML error along with that
/// error, if one occurred.
pub fn parse_multistatus(xml: &str, base_url: &str) -> (Vec<DavEntry>, Option<quick_xml::Error>) {
    let mut reader = Reader::from_str(xml);
    let mut entries = Vec::new();
    let mut parse_error = None;

    let mut response_depth: usize = 0;
    let mut href_depth: usize = 0;
    let mut resourcetype_depth: usize = 0;
    let mut contentlength_depth: usize = 0;

    let mut current_href = String::new();
    let mut current_href_set = false;
    let mut current_is_collection = false;
    let mut current_length_text = String::new();
    let mut current_length: Option<u64> = None;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                let name = e.name();
                let local = local_name(name.as_ref().as_bytes());
                match local {
                    b"response" => {
                        response_depth = response_depth.saturating_add(1);
                        if response_depth == 1 {
                            current_href.clear();
                            current_href_set = false;
                            current_is_collection = false;
                            current_length_text.clear();
                            current_length = None;
                            href_depth = 0;
                            resourcetype_depth = 0;
                            contentlength_depth = 0;
                        }
                    }
                    b"href" if response_depth == 1 => {
                        href_depth = href_depth.saturating_add(1);
                        if href_depth == 1 && !current_href_set {
                            current_href.clear();
                        }
                    }
                    b"resourcetype" if response_depth == 1 => {
                        resourcetype_depth = resourcetype_depth.saturating_add(1);
                    }
                    b"collection" if response_depth == 1 && resourcetype_depth > 0 => {
                        current_is_collection = true;
                    }
                    b"getcontentlength" if response_depth == 1 => {
                        contentlength_depth = contentlength_depth.saturating_add(1);
                        if contentlength_depth == 1 {
                            current_length_text.clear();
                        }
                    }
                    _ => {}
                }
            }
            Ok(Event::Empty(e)) => {
                let name = e.name();
                let local = local_name(name.as_ref().as_bytes());
                if local == b"collection" && response_depth == 1 && resourcetype_depth > 0 {
                    current_is_collection = true;
                }
            }
            Ok(Event::End(e)) => {
                let name = e.name();
                let local = local_name(name.as_ref().as_bytes());
                match local {
                    b"response" if response_depth > 0 => {
                        if response_depth == 1 {
                            let href = current_href.trim();
                            if !href.is_empty() {
                                let full_url = resolve_href(base_url, href);
                                entries.push(DavEntry {
                                    href: full_url,
                                    is_collection: current_is_collection,
                                    content_length: current_length,
                                });
                            }
                            href_depth = 0;
                            resourcetype_depth = 0;
                            contentlength_depth = 0;
                        }
                        response_depth = response_depth.saturating_sub(1);
                    }
                    b"href" if href_depth > 0 => {
                        if href_depth == 1 && !current_href_set {
                            current_href_set = !current_href.trim().is_empty();
                        }
                        href_depth = href_depth.saturating_sub(1);
                    }
                    b"resourcetype" if resourcetype_depth > 0 => {
                        resourcetype_depth = resourcetype_depth.saturating_sub(1);
                    }
                    b"getcontentlength" if contentlength_depth > 0 => {
                        if contentlength_depth == 1 {
                            current_length = current_length_text.trim().parse().ok();
                        }
                        contentlength_depth = contentlength_depth.saturating_sub(1);
                    }
                    _ => {}
                }
            }
            Ok(Event::Text(e)) => {
                let text = e.into_inner();
                if response_depth == 1 && href_depth == 1 && !current_href_set {
                    current_href.push_str(&text);
                } else if response_depth == 1 && contentlength_depth == 1 {
                    current_length_text.push_str(&text);
                }
            }
            Ok(Event::CData(e)) => {
                let text = e.into_inner();
                if response_depth == 1 && href_depth == 1 && !current_href_set {
                    current_href.push_str(&text);
                } else if response_depth == 1 && contentlength_depth == 1 {
                    current_length_text.push_str(&text);
                }
            }
            Ok(Event::GeneralRef(e)) => {
                if let Some(resolved) = resolve_general_ref(&e) {
                    if response_depth == 1 && href_depth == 1 && !current_href_set {
                        current_href.push_str(resolved.as_str());
                    } else if response_depth == 1 && contentlength_depth == 1 {
                        current_length_text.push_str(resolved.as_str());
                    }
                }
            }
            Ok(Event::Eof) => break,
            Err(e) => {
                parse_error = Some(e);
                break;
            }
            _ => {}
        }
    }

    (entries, parse_error)
}

fn resolve_general_ref(entity: &BytesRef<'_>) -> Option<String> {
    if let Ok(Some(ch)) = entity.resolve_char_ref() {
        return Some(ch.to_string());
    }
    let text = match &**entity {
        "amp" => "&",
        "lt" => "<",
        "gt" => ">",
        "quot" => "\"",
        "apos" => "'",
        _ => return None,
    };
    Some(text.to_string())
}

fn local_name(name: &[u8]) -> &[u8] {
    if let Some(pos) = name.iter().rposition(|&b| b == b':') {
        &name[pos + 1..]
    } else {
        name
    }
}

pub fn resolve_href(base_url: &str, href: &str) -> String {
    if starts_with_http_scheme(href) {
        return href.to_string();
    }
    if href.starts_with('/') {
        if let Some(pos) = base_url.find("://")
            && let Some(slash_pos) = base_url[pos + 3..].find('/')
        {
            let origin = &base_url[..pos + 3 + slash_pos];
            return format!("{origin}{href}");
        }
        return format!("{base_url}{href}");
    }
    // Relative reference without a leading slash resolves against the base directory.
    let base_no_query = base_url
        .split('?')
        .next()
        .unwrap_or(base_url)
        .split('#')
        .next()
        .unwrap_or(base_url);
    if base_no_query.ends_with('/') {
        format!("{base_no_query}{href}")
    } else if let Some(scheme_pos) = base_no_query.find("://") {
        let after_scheme = &base_no_query[scheme_pos + 3..];
        if let Some(last_slash) = after_scheme.rfind('/') {
            format!(
                "{}{href}",
                &base_no_query[..scheme_pos + 3 + last_slash + 1]
            )
        } else {
            format!("{base_no_query}/{href}")
        }
    } else {
        format!("{base_no_query}/{href}")
    }
}

fn starts_with_http_scheme(url: &str) -> bool {
    url.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        || url
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
}

pub fn is_self_reference(request_url: &str, href: &str) -> bool {
    let norm_req = request_url.trim_end_matches('/');
    let norm_href = href.trim_end_matches('/');
    norm_req == norm_href
}
