use aioduct::TokioClient;

use super::request_config::ExtraRequestConfig;
use super::webdav_xml::{DavEntry, is_self_reference, parse_multistatus};

pub struct RemoteFile {
    pub url: String,
    pub relative_path: String,
    pub size: Option<u64>,
}

pub async fn enumerate(
    client: &TokioClient,
    base_url: &str,
    extra: &ExtraRequestConfig,
    max_depth: Option<u32>,
) -> Result<Vec<RemoteFile>, aioduct::AioductError> {
    let mut results = Vec::new();
    let mut queue: Vec<(String, u32)> = vec![(base_url.to_string(), 0)];

    while let Some((url, depth)) = queue.pop() {
        if let Some(max) = max_depth
            && max > 0
            && depth > max
        {
            continue;
        }

        let entries = propfind(client, &url, extra).await?;

        for entry in entries {
            if entry.is_collection {
                // Don't recurse into the directory itself (href == request URL)
                if entry.href != url && !is_self_reference(&url, &entry.href) {
                    queue.push((entry.href, depth + 1));
                }
            } else {
                let relative = entry
                    .href
                    .strip_prefix(base_url)
                    .unwrap_or(&entry.href)
                    .trim_start_matches('/')
                    .to_string();
                results.push(RemoteFile {
                    url: entry.href,
                    relative_path: relative,
                    size: entry.content_length,
                });
            }
        }
    }

    Ok(results)
}

async fn propfind(
    client: &TokioClient,
    url: &str,
    extra: &ExtraRequestConfig,
) -> Result<Vec<DavEntry>, aioduct::AioductError> {
    let body = r#"<?xml version="1.0" encoding="utf-8"?>
<D:propfind xmlns:D="DAV:">
  <D:allprop/>
</D:propfind>"#;

    let mut req = client.request(http::Method::from_bytes(b"PROPFIND").unwrap(), url)?;
    req = req.header(
        http::HeaderName::from_static("depth"),
        http::HeaderValue::from_static("1"),
    );
    req = req.header(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("application/xml"),
    );
    req = extra.apply_to(req);
    req = req.body(body.as_bytes().to_vec());

    let resp = req.send().await?;
    let status = resp.status().as_u16();

    if status != 207 && !resp.status().is_success() {
        return Err(aioduct::AioductError::Status(resp.status()));
    }

    let xml = resp.text().await?;
    let (entries, err) = parse_multistatus(&xml, url);
    if let Some(e) = err {
        tracing::warn!("WebDAV XML parse error: {e}");
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::super::webdav_xml::{is_self_reference, parse_multistatus, resolve_href};

    #[test]
    fn parse_simple_multistatus() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href>/files/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/files/doc.pdf</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype/>
        <D:getcontentlength>12345</D:getcontentlength>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/files/subdir/</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype><D:collection/></D:resourcetype>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let (entries, err) = parse_multistatus(xml, "http://example.com/files/");
        assert!(err.is_none());
        assert_eq!(entries.len(), 3);

        // First is the directory itself
        assert!(entries[0].is_collection);
        assert_eq!(entries[0].href, "http://example.com/files/");

        // Second is a file
        assert!(!entries[1].is_collection);
        assert_eq!(entries[1].href, "http://example.com/files/doc.pdf");
        assert_eq!(entries[1].content_length, Some(12345));

        // Third is a subdirectory
        assert!(entries[2].is_collection);
        assert_eq!(entries[2].href, "http://example.com/files/subdir/");
    }

    #[test]
    fn empty_elements_do_not_leak_parser_state() {
        let xml = r#"<D:multistatus xmlns:D="DAV:">
  <D:response>
    <D:href/>
    <D:propstat>
      <D:prop>
        <D:resourcetype/>
        <D:getcontentlength/>
        <D:displayname>9999</D:displayname>
      </D:prop>
      <D:status>HTTP/1.1 200 OK</D:status>
    </D:propstat>
  </D:response>
  <D:response>
    <D:href>/files/a&amp;b.txt</D:href>
    <D:propstat>
      <D:prop>
        <D:resourcetype/>
        <D:collection/>
        <D:getcontentlength>42</D:getcontentlength>
      </D:prop>
    </D:propstat>
  </D:response>
</D:multistatus>"#;

        let (entries, err) = parse_multistatus(xml, "http://example.com/files/");
        assert!(err.is_none());
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].href, "http://example.com/files/a&b.txt");
        assert!(!entries[0].is_collection);
        assert_eq!(entries[0].content_length, Some(42));
    }

    #[test]
    fn self_reference_detection() {
        assert!(is_self_reference(
            "http://example.com/files/",
            "http://example.com/files/"
        ));
        assert!(is_self_reference(
            "http://example.com/files/",
            "http://example.com/files"
        ));
        assert!(!is_self_reference(
            "http://example.com/files/",
            "http://example.com/files/subdir/"
        ));
    }

    #[test]
    fn resolve_relative_href() {
        assert_eq!(
            resolve_href("http://example.com/dav/", "/dav/file.txt"),
            "http://example.com/dav/file.txt"
        );
        assert_eq!(
            resolve_href("http://example.com/dav/", "file.txt"),
            "http://example.com/dav/file.txt"
        );
        assert_eq!(
            resolve_href("http://example.com/dav/", "http://example.com/dav/file.txt"),
            "http://example.com/dav/file.txt"
        );
        assert_eq!(
            resolve_href(
                "http://example.com/dav/",
                "HTTPS://example.com/dav/file.txt"
            ),
            "HTTPS://example.com/dav/file.txt"
        );
        assert_eq!(
            resolve_href("http://example.com", "file.txt"),
            "http://example.com/file.txt"
        );
    }
}
