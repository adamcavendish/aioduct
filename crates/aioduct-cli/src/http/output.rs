use std::io::{IsTerminal, Write};
use std::path::Path;

use aioduct::Response;
use http::StatusCode;

fn version_string(v: http::Version) -> &'static str {
    match v {
        http::Version::HTTP_09 => "0.9",
        http::Version::HTTP_10 => "1.0",
        http::Version::HTTP_11 => "1.1",
        http::Version::HTTP_2 => "2",
        http::Version::HTTP_3 => "3",
        _ => "?",
    }
}

pub(crate) async fn stream_body_to_stdout(resp: Response) -> Result<(), aioduct::AioductError> {
    let mut stream = resp.into_bytes_stream();
    let mut last_byte = 0u8;
    while let Some(chunk) = stream.next().await {
        let data = chunk?;
        let mut out = std::io::stdout().lock();
        out.write_all(&data).map_err(aioduct::AioductError::from)?;
        out.flush().map_err(aioduct::AioductError::from)?;
        drop(out);
        if !data.is_empty() {
            last_byte = data[data.len() - 1];
        }
    }
    if atty_stdout() && last_byte != b'\n' {
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(b"\n");
    }
    Ok(())
}

pub(crate) async fn stream_body_to_file(
    resp: Response,
    path: &Path,
) -> Result<(), aioduct::AioductError> {
    use std::io::Write;
    let mut file = std::fs::File::create(path).map_err(aioduct::AioductError::from)?;
    let mut stream = resp.into_bytes_stream();
    while let Some(chunk) = stream.next().await {
        let data = chunk?;
        file.write_all(&data).map_err(aioduct::AioductError::from)?;
    }
    Ok(())
}

pub fn dump_headers_file(
    version: http::Version,
    status: StatusCode,
    headers: &[(String, String)],
    path: &Path,
) -> Result<(), aioduct::AioductError> {
    let mut out = std::fs::File::create(path).map_err(aioduct::AioductError::from)?;
    writeln!(out, "HTTP/{} {}", version_string(version), status)
        .map_err(aioduct::AioductError::from)?;
    for (name, value) in headers {
        writeln!(out, "{}: {}", name, value).map_err(aioduct::AioductError::from)?;
    }
    writeln!(out).map_err(aioduct::AioductError::from)?;
    Ok(())
}

pub fn write_headers_stdout(
    version: http::Version,
    status: StatusCode,
    headers: &[(String, String)],
) {
    println!("HTTP/{} {}", version_string(version), status);
    for (name, value) in headers {
        println!("{}: {}", name, value);
    }
    println!();
}

pub fn print_write_out(fmt: &str, status: http::StatusCode) {
    let output = fmt
        .replace("%{http_code}", &status.as_u16().to_string())
        .replace("%{response_code}", &status.as_u16().to_string())
        .replace("\\n", "\n");
    print!("{output}");
}

pub fn filename_from_url(url: &str) -> String {
    let path = url
        .split('?')
        .next()
        .unwrap_or(url)
        .split('#')
        .next()
        .unwrap_or(url);

    let name = path.rsplit('/').next().unwrap_or("output");
    let name = name.trim();

    if name.is_empty() {
        "output".to_string()
    } else {
        name.to_string()
    }
}

fn atty_stdout() -> bool {
    std::io::stdout().is_terminal()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filename_extraction() {
        assert_eq!(
            filename_from_url("https://example.com/file.tar.gz"),
            "file.tar.gz"
        );
        assert_eq!(filename_from_url("https://example.com/"), "output");
        assert_eq!(filename_from_url("https://example.com/dl?v=1"), "dl");
    }

    #[test]
    fn version_string_formats() {
        assert_eq!(version_string(http::Version::HTTP_09), "0.9");
        assert_eq!(version_string(http::Version::HTTP_10), "1.0");
        assert_eq!(version_string(http::Version::HTTP_11), "1.1");
        assert_eq!(version_string(http::Version::HTTP_2), "2");
        assert_eq!(version_string(http::Version::HTTP_3), "3");
    }

    #[test]
    fn write_out_format() {
        let mut buf = String::new();
        let formatted = "%{http_code}"
            .replace("%{http_code}", &200u16.to_string())
            .replace("\\n", "\n");
        buf.push_str(&formatted);
        assert_eq!(buf, "200");
    }
}
