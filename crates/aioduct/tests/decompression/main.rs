#[cfg(all(
    feature = "tokio",
    any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )
))]
mod codec_coverage;
#[cfg(all(
    feature = "tokio",
    any(
        feature = "gzip",
        feature = "deflate",
        feature = "brotli",
        feature = "zstd"
    )
))]
mod encoding_headers;
#[cfg(any(feature = "tokio", feature = "smol", feature = "compio"))]
mod multi_runtime;
#[cfg(all(feature = "tokio", feature = "gzip"))]
mod no_decompression;
#[cfg(all(feature = "tokio", any(feature = "gzip", feature = "zstd")))]
mod range_and_partial;
#[cfg(feature = "tokio")]
mod tokio_cases;
