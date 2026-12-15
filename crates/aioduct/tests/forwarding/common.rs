use http::header::{HOST, HeaderValue};
use http::uri::Authority;
use http::{Request, Version};

pub(crate) fn valid_forward_request<B>(mut request: Request<B>) -> Request<B> {
    if request.version() == Version::HTTP_11 && !request.headers().contains_key(HOST) {
        let host = request
            .uri()
            .authority()
            .map(Authority::as_str)
            .unwrap_or("downstream.test")
            .to_owned();
        request
            .headers_mut()
            .insert(HOST, HeaderValue::from_str(&host).unwrap());
    }
    request
}
