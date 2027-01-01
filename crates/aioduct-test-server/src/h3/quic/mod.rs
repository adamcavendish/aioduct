//! Zero-`unsafe` async QUIC server endpoint and connection driver built
//! directly on pure Sans-IO `quinn-proto` and `quinn-udp`.

mod connection;
mod endpoint;
mod runtime;
mod stream;
mod udp;

pub use connection::{
    AcceptBi, AcceptUni, Closed, Connecting, Connection, OpenBi, OpenUni, ZeroRttAccepted,
};
pub use endpoint::{Accept, Endpoint, EndpointStats, Incoming, IncomingFuture};
pub use quinn_proto::crypto::rustls::{HandshakeData, QuicServerConfig};
pub use quinn_proto::{
    ApplicationClose, Chunk, ConnectionError, ConnectionStats, EndpointConfig, ServerConfig,
    StreamId, TransportConfig, VarInt,
};
pub use runtime::{BoxUnitFuture, ServerRuntime, TokioServerRuntime};
pub use stream::{
    ClosedStream, ReadError, ReadExactError, ReadToEndError, RecvStream, SendStream, Stopped,
    WriteError,
};
pub use udp::{
    EcnCodepoint, ServerUdpSender, ServerUdpSocket, TokioUdpSocket, UdpRecvMeta, UdpTransmit,
};
