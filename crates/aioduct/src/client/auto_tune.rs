use http::header::UPGRADE;
use http::{Method, Request, Version};
use http_body::Body;

use crate::auto_tune::AutoTuneConfig;
use crate::pool::ProtocolHint;

/// Select the protocol for one finalized request without inspecting or
/// buffering its body.
#[inline]
pub(super) fn select_protocol<B: Body>(
    config: Option<&AutoTuneConfig>,
    explicit_version: Option<Version>,
    hint: ProtocolHint,
    request: &Request<B>,
) -> ProtocolHint {
    if !matches!(hint, ProtocolHint::Auto | ProtocolHint::AdaptiveH2c) {
        return hint;
    }
    // HTTP/1.1 is also the request builder's implicit default. Only an
    // explicit choice pins that version. Dispatch validates HTTP/3 itself.
    match request.version() {
        Version::HTTP_11 if explicit_version.is_none() => {}
        Version::HTTP_10 | Version::HTTP_11 => return ProtocolHint::AutoHttp1,
        Version::HTTP_2 => return ProtocolHint::Http2,
        _ => return ProtocolHint::Auto,
    }
    if (hint == ProtocolHint::Auto && config.is_none())
        || request.method() == Method::CONNECT
        || request.headers().contains_key(UPGRADE)
    {
        return ProtocolHint::Auto;
    }
    if let Some(config) = config
        && let Some(size) = request.body().size_hint().exact()
        && size >= config.large_body_threshold
    {
        return ProtocolHint::Http1;
    }
    hint
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use http_body::{Frame, SizeHint};
    use std::convert::Infallible;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Clone)]
    struct KnownBody(u64);

    impl Body for KnownBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(None)
        }

        fn size_hint(&self) -> SizeHint {
            let mut hint = SizeHint::new();
            hint.set_exact(self.0);
            hint
        }
    }

    struct UnknownBody;

    impl Body for UnknownBody {
        type Data = Bytes;
        type Error = Infallible;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            Poll::Ready(None)
        }

        fn size_hint(&self) -> SizeHint {
            SizeHint::new()
        }
    }

    fn request<B>(body: B) -> Request<B> {
        Request::new(body)
    }

    #[test]
    fn disabled_policy_preserves_protocol_hint() {
        let request = request(KnownBody(u64::MAX));
        for hint in [ProtocolHint::Auto, ProtocolHint::Http1, ProtocolHint::Http2] {
            assert_eq!(select_protocol(None, None, hint, &request), hint);
        }
    }

    #[test]
    fn large_exact_body_uses_http1() {
        let config = AutoTuneConfig::default();
        let body = KnownBody(16 * 1024 * 1024);
        assert_eq!(
            select_protocol(Some(&config), None, ProtocolHint::Auto, &request(body)),
            ProtocolHint::Http1
        );
    }

    #[test]
    fn threshold_is_inclusive() {
        let config = AutoTuneConfig::default();
        let body = KnownBody(16 * 1024 * 1024 - 1);
        assert_eq!(
            select_protocol(Some(&config), None, ProtocolHint::Auto, &request(body)),
            ProtocolHint::Auto
        );
    }

    #[test]
    fn custom_threshold_is_used() {
        let config = AutoTuneConfig::default().large_body_threshold(64);
        assert_eq!(
            select_protocol(
                Some(&config),
                None,
                ProtocolHint::Auto,
                &request(KnownBody(63))
            ),
            ProtocolHint::Auto
        );
        assert_eq!(
            select_protocol(
                Some(&config),
                None,
                ProtocolHint::Auto,
                &request(KnownBody(64))
            ),
            ProtocolHint::Http1
        );
    }

    #[test]
    fn unknown_body_stays_automatic() {
        let config = AutoTuneConfig::default();
        assert_eq!(
            select_protocol(
                Some(&config),
                None,
                ProtocolHint::Auto,
                &request(UnknownBody)
            ),
            ProtocolHint::Auto
        );
    }

    #[test]
    fn explicit_settings_win() {
        let config = AutoTuneConfig::default();
        let body = KnownBody(16 * 1024 * 1024);
        let request = request(body);
        assert_eq!(
            select_protocol(Some(&config), None, ProtocolHint::Http2, &request),
            ProtocolHint::Http2
        );
        for policy in [None, Some(&config)] {
            for (version, hint) in [
                (Version::HTTP_10, ProtocolHint::AutoHttp1),
                (Version::HTTP_11, ProtocolHint::AutoHttp1),
                (Version::HTTP_2, ProtocolHint::Http2),
                (Version::HTTP_3, ProtocolHint::Auto),
            ] {
                let mut req = request.clone();
                *req.version_mut() = version;
                for preference in [ProtocolHint::Auto, ProtocolHint::AdaptiveH2c] {
                    assert_eq!(
                        select_protocol(policy, Some(version), preference, &req),
                        hint
                    );
                    if version != Version::HTTP_11 {
                        assert_eq!(select_protocol(policy, None, preference, &req), hint);
                    }
                }
            }
        }
    }

    #[test]
    fn adaptive_h2c_only_replaces_automatic_cleartext_selection() {
        let config = AutoTuneConfig::new().large_body_threshold(8);
        let mut req = request(KnownBody(7));
        let select = |req: &Request<KnownBody>| {
            select_protocol(Some(&config), None, ProtocolHint::AdaptiveH2c, req)
        };
        assert_eq!(select(&req), ProtocolHint::AdaptiveH2c);
        assert_eq!(select(&request(KnownBody(8))), ProtocolHint::Http1);
        *req.method_mut() = Method::CONNECT;
        assert_eq!(select(&req), ProtocolHint::Auto);
        *req.method_mut() = Method::GET;
        req.headers_mut()
            .insert(UPGRADE, "websocket".parse().unwrap());
        assert_eq!(select(&req), ProtocolHint::Auto);
    }

    #[test]
    fn upgrade_and_connect_are_automatic() {
        let config = AutoTuneConfig::default();
        let body = KnownBody(16 * 1024 * 1024);
        let upgrade = Request::builder()
            .header(http::header::UPGRADE, "websocket")
            .body(body.clone())
            .expect("request builder should accept test headers");
        assert_eq!(
            select_protocol(Some(&config), None, ProtocolHint::Auto, &upgrade),
            ProtocolHint::Auto
        );

        let connect = Request::builder()
            .method(http::Method::CONNECT)
            .body(body)
            .expect("request builder should accept CONNECT");
        assert_eq!(
            select_protocol(Some(&config), None, ProtocolHint::Auto, &connect),
            ProtocolHint::Auto
        );
    }
}
