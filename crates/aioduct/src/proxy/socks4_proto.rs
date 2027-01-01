//! Pure Sans-IO SOCKS4 and SOCKS4a client handshake state machine and wire codecs.
//!
//! Runtime-free, socket-free, clock-free, and `#![forbid(unsafe_code)]` so every
//! framing boundary, NUL-byte validation rule, flush ordering invariant, reply
//! code check, and trailing-byte handoff is deterministically verifiable under
//! unit tests, libFuzzer, and Miri.

#![forbid(unsafe_code)]

use std::io;
use std::net::Ipv4Addr;

use crate::proxy::{ProxyAuth, ProxyError, ProxyProtocol, Socks4ReplyCode, SocksProtocolKind};

const SOCKS4_VERSION: u8 = 0x04;
const CMD_CONNECT: u8 = 0x01;
const REPLY_VERSION: u8 = 0x00;
const REPLY_GRANTED: u8 = 0x5A;
const REPLY_LEN: usize = 8;

/// Decoded successful SOCKS4 / SOCKS4a `CONNECT` reply.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Socks4Reply {
    /// Bound port reported by the SOCKS4 proxy.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) bound_port: u16,
    /// Bound IPv4 address reported by the SOCKS4 proxy.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) bound_addr: Ipv4Addr,
}

/// Next I/O operation required to advance [`Socks4Handshake`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Socks4Action<'a> {
    /// Write a non-empty prefix of these request bytes, then call
    /// [`Socks4Handshake::advance_tx`].
    Write(&'a [u8]),
    /// Flush the outbound stream before reading the reply, then call
    /// [`Socks4Handshake::on_flushed`].
    Flush,
    /// Read up to `max_bytes` from the peer (capping at `max_bytes` prevents
    /// over-reading into tunneled application bytes), then call
    /// [`Socks4Handshake::feed`] (or [`Socks4Handshake::on_eof`] on 0 bytes).
    Read { max_bytes: usize },
    /// Handshake succeeded; the stream is now tunneled to the destination.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    Complete(Socks4Reply),
}

enum State {
    Writing { tx: Vec<u8>, written: usize },
    Flushing,
    Reading { buf: [u8; REPLY_LEN], filled: usize },
    Complete(Socks4Reply),
    Failed,
}

/// Pure Sans-IO byte-buffered state machine for a single SOCKS4 or SOCKS4a
/// `CONNECT` handshake.
pub(crate) struct Socks4Handshake {
    protocol: ProxyProtocol,
    state: State,
}

impl Socks4Handshake {
    /// Construct a SOCKS4 handshake state machine targeting a locally resolved
    /// IPv4 address.
    ///
    /// Validates `userid` upfront before any I/O and ignores any configured
    /// password (SOCKS4 carries only a NUL-terminated user ID).
    pub(crate) fn new_v4(
        addr: Ipv4Addr,
        port: u16,
        auth: Option<&ProxyAuth>,
    ) -> Result<Self, ProxyError> {
        let userid = auth.map_or(&b""[..], |a| a.username.as_bytes());
        let tx = encode_socks4_request(addr, port, userid)?;
        Ok(Self {
            protocol: ProxyProtocol::Socks4,
            state: State::Writing { tx, written: 0 },
        })
    }

    /// Construct a SOCKS4a handshake state machine targeting a remote hostname
    /// resolved by the proxy (`DSTIP = 0.0.0.1`).
    ///
    /// Validates both `userid` and `host` for embedded NUL bytes upfront before
    /// any I/O and ignores any configured password.
    pub(crate) fn new_v4a(
        host: &str,
        port: u16,
        auth: Option<&ProxyAuth>,
    ) -> Result<Self, ProxyError> {
        let userid = auth.map_or(&b""[..], |a| a.username.as_bytes());
        let tx = encode_socks4a_request(host, port, userid)?;
        Ok(Self {
            protocol: ProxyProtocol::Socks4a,
            state: State::Writing { tx, written: 0 },
        })
    }

    /// Protocol variant (`Socks4` or `Socks4a`) associated with this handshake.
    pub(crate) const fn protocol(&self) -> ProxyProtocol {
        self.protocol
    }

    /// Inspect the next required I/O action for the driving transport.
    pub(crate) fn action(&self) -> Result<Socks4Action<'_>, ProxyError> {
        match &self.state {
            State::Writing { tx, written } => Ok(Socks4Action::Write(&tx[*written..])),
            State::Flushing => Ok(Socks4Action::Flush),
            State::Reading { filled, .. } => Ok(Socks4Action::Read {
                max_bytes: REPLY_LEN.saturating_sub(*filled),
            }),
            State::Complete(reply) => Ok(Socks4Action::Complete(*reply)),
            State::Failed => Err(ProxyError::Internal {
                message: "SOCKS4 handshake state machine already failed",
            }),
        }
    }

    /// Exact remaining reply byte count needed when in the reading state.
    #[cfg_attr(not(any(test, feature = "__fuzz")), allow(dead_code))]
    pub(crate) const fn read_hint(&self) -> Option<usize> {
        match self.state {
            State::Reading { filled, .. } => Some(REPLY_LEN.saturating_sub(filled)),
            _ => None,
        }
    }

    /// Record that `n` outbound request bytes were written to the peer.
    pub(crate) fn advance_tx(&mut self, n: usize) -> Result<(), ProxyError> {
        let State::Writing { tx, written } = &mut self.state else {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "SOCKS4 advance_tx called outside Writing state",
            });
        };
        let remaining = tx.len().saturating_sub(*written);
        if n == 0 || n > remaining {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "SOCKS4 advance_tx byte count out of bounds",
            });
        }
        *written += n;
        if *written == tx.len() {
            self.state = State::Flushing;
        }
        Ok(())
    }

    /// Record that the outbound transport was flushed after writing the request.
    pub(crate) fn on_flushed(&mut self) -> Result<(), ProxyError> {
        if !matches!(self.state, State::Flushing) {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "SOCKS4 on_flushed called outside Flushing state",
            });
        }
        self.state = State::Reading {
            buf: [0u8; REPLY_LEN],
            filled: 0,
        };
        Ok(())
    }

    /// Feed reply bytes from the peer and return the exact number of bytes
    /// consumed from `input`.
    ///
    /// Any unconsumed suffix `&input[consumed..]` after transitioning to
    /// [`Socks4Action::Complete`] belongs to the tunneled protocol stream.
    pub(crate) fn feed(&mut self, input: &[u8]) -> Result<usize, ProxyError> {
        let State::Reading { buf, filled } = &mut self.state else {
            self.state = State::Failed;
            return Err(ProxyError::Internal {
                message: "SOCKS4 feed called outside Reading state",
            });
        };
        if input.is_empty() {
            return Ok(0);
        }
        let need = REPLY_LEN.saturating_sub(*filled);
        let take = input.len().min(need);
        buf[*filled..*filled + take].copy_from_slice(&input[..take]);
        *filled += take;

        if *filled == REPLY_LEN {
            let reply = *buf;
            match parse_socks4_reply(self.protocol, &reply) {
                Ok(parsed) => {
                    self.state = State::Complete(parsed);
                    Ok(take)
                }
                Err(error) => {
                    self.state = State::Failed;
                    Err(error)
                }
            }
        } else {
            Ok(take)
        }
    }

    /// Report an unexpected EOF from the peer before handshake completion.
    ///
    /// Valid only in the reading phase; calling `on_eof` out of phase or after
    /// completion poisons the state machine and returns [`ProxyError::Internal`].
    pub(crate) fn on_eof(&mut self) -> ProxyError {
        let in_reading = matches!(self.state, State::Reading { .. });
        self.state = State::Failed;
        if in_reading {
            socks4_eof(self.protocol)
        } else {
            ProxyError::Internal {
                message: "SOCKS4 on_eof called outside Reading state",
            }
        }
    }

    /// Report a zero-byte write (`WriteZero`) from the peer transport.
    ///
    /// Valid only in the writing phase; calling `on_write_zero` out of phase
    /// or after completion poisons the state machine and returns
    /// [`ProxyError::Internal`].
    pub(crate) fn on_write_zero(&mut self) -> ProxyError {
        let in_writing = matches!(self.state, State::Writing { .. });
        self.state = State::Failed;
        if in_writing {
            ProxyError::Io {
                protocol: self.protocol,
                kind: io::ErrorKind::WriteZero,
                os_code: None,
                message: "SOCKS4: proxy closed connection".to_owned(),
            }
        } else {
            ProxyError::Internal {
                message: "SOCKS4 on_write_zero called outside Writing state",
            }
        }
    }
}

fn socks4_eof(protocol: ProxyProtocol) -> ProxyError {
    ProxyError::Io {
        protocol,
        kind: io::ErrorKind::UnexpectedEof,
        os_code: None,
        message: "SOCKS4: proxy closed connection".to_owned(),
    }
}

/// Encode a SOCKS4 `CONNECT` request frame.
pub(crate) fn encode_socks4_request(
    addr: Ipv4Addr,
    port: u16,
    userid: &[u8],
) -> Result<Vec<u8>, ProxyError> {
    if userid.contains(&0) {
        return Err(ProxyError::Socks4UserIdContainsNul);
    }

    let mut request = Vec::with_capacity(9 + userid.len());
    request.extend_from_slice(&[SOCKS4_VERSION, CMD_CONNECT]);
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&addr.octets());
    request.extend_from_slice(userid);
    request.push(0);
    Ok(request)
}

/// Encode a SOCKS4a `CONNECT` request frame (`DSTIP = 0.0.0.1` + NUL-terminated host).
pub(crate) fn encode_socks4a_request(
    host: &str,
    port: u16,
    userid: &[u8],
) -> Result<Vec<u8>, ProxyError> {
    if userid.contains(&0) {
        return Err(ProxyError::Socks4UserIdContainsNul);
    }
    if host.as_bytes().contains(&0) {
        return Err(ProxyError::Socks4HostnameContainsNul);
    }

    // SOCKS4a: set DSTIP to 0.0.0.1 to signal domain-based addressing.
    let mut request = Vec::with_capacity(10 + userid.len() + host.len());
    request.extend_from_slice(&[SOCKS4_VERSION, CMD_CONNECT]);
    request.extend_from_slice(&port.to_be_bytes());
    request.extend_from_slice(&[0, 0, 0, 1]);
    request.extend_from_slice(userid);
    request.push(0);
    request.extend_from_slice(host.as_bytes());
    request.push(0);
    Ok(request)
}

/// Parse an 8-byte SOCKS4 / SOCKS4a `CONNECT` reply prefix.
pub(crate) fn parse_socks4_reply(
    protocol: ProxyProtocol,
    reply: &[u8],
) -> Result<Socks4Reply, ProxyError> {
    if reply.len() < REPLY_LEN {
        return Err(socks4_eof(protocol));
    }
    if reply[0] != REPLY_VERSION {
        return Err(ProxyError::SocksProtocol(
            SocksProtocolKind::UnexpectedSocks4ReplyVersion { version: reply[0] },
        ));
    }
    if reply[1] != REPLY_GRANTED {
        return Err(ProxyError::Socks4Rejected {
            code: Socks4ReplyCode::from_byte(reply[1]),
        });
    }

    let bound_port = u16::from_be_bytes([reply[2], reply[3]]);
    let bound_addr = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
    Ok(Socks4Reply {
        bound_port,
        bound_addr,
    })
}

#[cfg(feature = "__fuzz")]
#[doc(hidden)]
#[allow(missing_docs)]
pub(crate) mod fuzz_harness {
    use std::net::Ipv4Addr;

    use crate::proxy::{ProxyAuth, ProxyError, ProxyProtocol};

    use super::{
        CMD_CONNECT, REPLY_LEN, SOCKS4_VERSION, Socks4Action, Socks4Handshake, Socks4Reply,
        encode_socks4_request as encode_v4, encode_socks4a_request as encode_v4a,
        parse_socks4_reply as parse_reply,
    };

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    pub enum FuzzSocks4ErrorKind {
        Io,
        Protocol,
        ConnectRejected { code: u8, retryable: bool },
    }

    impl From<ProxyError> for FuzzSocks4ErrorKind {
        fn from(error: ProxyError) -> Self {
            let retryable = error.is_target_connect_failure();
            match error {
                ProxyError::Io { .. } => Self::Io,
                ProxyError::Socks4Rejected { code } => Self::ConnectRejected {
                    code: code.code(),
                    retryable,
                },
                _ => Self::Protocol,
            }
        }
    }

    pub fn encode_socks4_request(
        addr: Ipv4Addr,
        port: u16,
        userid: &[u8],
    ) -> Result<Vec<u8>, FuzzSocks4ErrorKind> {
        encode_v4(addr, port, userid).map_err(FuzzSocks4ErrorKind::from)
    }

    pub fn encode_socks4a_request(
        host: &str,
        port: u16,
        userid: &[u8],
    ) -> Result<Vec<u8>, FuzzSocks4ErrorKind> {
        encode_v4a(host, port, userid).map_err(FuzzSocks4ErrorKind::from)
    }

    pub fn parse_socks4_reply(reply: &[u8]) -> Result<(u16, Ipv4Addr), FuzzSocks4ErrorKind> {
        parse_reply(ProxyProtocol::Socks4, reply)
            .map(|r| (r.bound_port, r.bound_addr))
            .map_err(FuzzSocks4ErrorKind::from)
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FuzzDecodedSocks4Request {
        pub port: u16,
        pub addr: Ipv4Addr,
        pub userid: Vec<u8>,
        pub host: Option<Vec<u8>>,
    }

    pub fn decode_socks4_request_roundtrip(
        wire: &[u8],
    ) -> Result<FuzzDecodedSocks4Request, String> {
        if wire.len() < 9 {
            return Err("SOCKS4 request shorter than 9 bytes".to_owned());
        }
        if wire[0] != SOCKS4_VERSION || wire[1] != CMD_CONNECT {
            return Err(format!(
                "unexpected SOCKS4 header bytes [{}, {}]",
                wire[0], wire[1]
            ));
        }
        let port = u16::from_be_bytes([wire[2], wire[3]]);
        let addr = Ipv4Addr::new(wire[4], wire[5], wire[6], wire[7]);
        let rest = &wire[8..];
        let Some(uid_end) = rest.iter().position(|&b| b == 0) else {
            return Err("missing NUL terminator for SOCKS4 userid".to_owned());
        };
        let userid = rest[..uid_end].to_vec();
        let after_uid = &rest[uid_end + 1..];
        if addr.octets()[0..3] == [0, 0, 0] && addr.octets()[3] != 0 {
            let Some(host_end) = after_uid.iter().position(|&b| b == 0) else {
                return Err("missing NUL terminator for SOCKS4a hostname".to_owned());
            };
            if host_end + 1 != after_uid.len() {
                return Err("trailing bytes after SOCKS4a hostname NUL".to_owned());
            }
            let host = after_uid[..host_end].to_vec();
            Ok(FuzzDecodedSocks4Request {
                port,
                addr,
                userid,
                host: Some(host),
            })
        } else {
            if !after_uid.is_empty() {
                return Err("trailing bytes after SOCKS4 userid NUL".to_owned());
            }
            Ok(FuzzDecodedSocks4Request {
                port,
                addr,
                userid,
                host: None,
            })
        }
    }

    type DriveOutcome = (Vec<u8>, Result<(Socks4Reply, usize), ProxyError>);

    fn drive_with_splits(
        mut machine: Socks4Handshake,
        server_bytes: &[u8],
        write_step: usize,
        read_splits: &[usize],
    ) -> DriveOutcome {
        let mut written = Vec::new();
        let mut flushed = false;
        let mut pos = 0usize;
        let mut split_idx = 0usize;

        loop {
            match machine.action() {
                Ok(Socks4Action::Write(pending)) => {
                    assert!(!flushed, "SOCKS4 wrote bytes after flushing");
                    let take = if write_step == 0 {
                        pending.len()
                    } else {
                        pending.len().min(write_step)
                    };
                    written.extend_from_slice(&pending[..take]);
                    if let Err(err) = machine.advance_tx(take) {
                        return (written, Err(err));
                    }
                }
                Ok(Socks4Action::Flush) => {
                    assert!(!flushed, "SOCKS4 requested duplicate flush");
                    flushed = true;
                    if let Err(err) = machine.on_flushed() {
                        return (written, Err(err));
                    }
                }
                Ok(Socks4Action::Read { max_bytes }) => {
                    assert!(flushed, "SOCKS4 attempted Read before Flush");
                    assert_eq!(machine.read_hint(), Some(max_bytes));
                    assert_eq!(max_bytes, REPLY_LEN - pos);
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (written, Err(err));
                    }
                    let chunk_len = match read_splits.get(split_idx).copied() {
                        Some(0) | None => server_bytes.len() - pos,
                        Some(n) => (server_bytes.len() - pos).min(n),
                    };
                    split_idx += 1;
                    let chunk = &server_bytes[pos..pos + chunk_len];
                    match machine.feed(chunk) {
                        Ok(consumed) => {
                            assert!(consumed <= chunk.len());
                            pos += consumed;
                        }
                        Err(err) => return (written, Err(err)),
                    }
                }
                Ok(Socks4Action::Complete(reply)) => {
                    assert_eq!(machine.read_hint(), None);
                    return (written, Ok((reply, pos)));
                }
                Err(err) => return (written, Err(err)),
            }
        }
    }

    /// Verify strict chunk-boundary invariance for [`Socks4Handshake`] across
    /// whole-buffer, 1-byte, and arbitrary fuzz-driven splits.
    pub fn check_socks4_state_machine_chunk_invariance(
        is_socks4a: bool,
        addr: Ipv4Addr,
        host: &str,
        port: u16,
        auth: Option<(&str, &str)>,
        server_bytes: &[u8],
        read_splits: &[usize],
    ) {
        let auth_owned = auth.map(|(u, p)| ProxyAuth {
            username: u.to_owned(),
            password: p.to_owned(),
        });
        let make = || {
            if is_socks4a {
                Socks4Handshake::new_v4a(host, port, auth_owned.as_ref())
            } else {
                Socks4Handshake::new_v4(addr, port, auth_owned.as_ref())
            }
        };

        let Ok(m_whole) = make() else {
            assert!(make().is_err());
            return;
        };
        let Ok(m_one) = make() else {
            return;
        };
        let Ok(m_split) = make() else {
            return;
        };

        let one_splits = vec![1usize; server_bytes.len().saturating_add(1)];
        let (tx_whole, res_whole) = drive_with_splits(m_whole, server_bytes, 0, &[]);
        let (tx_one, res_one) = drive_with_splits(m_one, server_bytes, 1, &one_splits);
        let (tx_split, res_split) = drive_with_splits(m_split, server_bytes, 3, read_splits);

        assert_eq!(tx_whole, tx_one, "SOCKS4 outbound bytes diverged");
        assert_eq!(tx_whole, tx_split, "SOCKS4 outbound bytes diverged");
        assert_eq!(res_whole, res_one, "SOCKS4 whole vs 1-byte result diverged");
        assert_eq!(
            res_whole, res_split,
            "SOCKS4 whole vs arbitrary-split result diverged"
        );

        if let Err(err) = &res_whole {
            assert!(
                !matches!(err, ProxyError::Internal { .. }),
                "valid SOCKS4 state-machine drive produced internal error: {err:?}"
            );
        }

        let protocol = if is_socks4a {
            ProxyProtocol::Socks4a
        } else {
            ProxyProtocol::Socks4
        };
        let direct = parse_reply(protocol, server_bytes);
        assert_eq!(
            res_whole.as_ref().map(|(r, _)| *r),
            direct.as_ref().copied(),
            "SOCKS4 machine disagreed with parse_socks4_reply"
        );
        if let Ok((_, consumed)) = res_whole {
            assert_eq!(consumed, REPLY_LEN);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_reply(code: u8) -> [u8; 8] {
        [0x00, code, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
    }

    fn drive_sync(
        mut machine: Socks4Handshake,
        server_bytes: &[u8],
        write_chunk: usize,
        read_chunk: usize,
    ) -> (Vec<u8>, bool, usize, Result<Socks4Reply, ProxyError>) {
        let mut written = Vec::new();
        let mut flushed = false;
        let mut pos = 0usize;

        loop {
            match machine.action() {
                Ok(Socks4Action::Write(pending)) => {
                    assert!(!flushed, "write after flush");
                    let n = if write_chunk == 0 {
                        pending.len()
                    } else {
                        pending.len().min(write_chunk)
                    };
                    written.extend_from_slice(&pending[..n]);
                    machine.advance_tx(n).unwrap();
                }
                Ok(Socks4Action::Flush) => {
                    assert!(!flushed, "duplicate flush");
                    flushed = true;
                    machine.on_flushed().unwrap();
                }
                Ok(Socks4Action::Read { max_bytes }) => {
                    assert!(flushed, "read before flush");
                    assert_eq!(machine.read_hint(), Some(max_bytes));
                    if pos >= server_bytes.len() {
                        let err = machine.on_eof();
                        return (written, flushed, pos, Err(err));
                    }
                    let n = if read_chunk == 0 {
                        server_bytes.len() - pos
                    } else {
                        (server_bytes.len() - pos).min(read_chunk)
                    };
                    match machine.feed(&server_bytes[pos..pos + n]) {
                        Ok(consumed) => pos += consumed,
                        Err(err) => return (written, flushed, pos, Err(err)),
                    }
                }
                Ok(Socks4Action::Complete(reply)) => {
                    assert_eq!(machine.read_hint(), None);
                    return (written, flushed, pos, Ok(reply));
                }
                Err(err) => return (written, flushed, pos, Err(err)),
            }
        }
    }

    #[test]
    fn identd_and_protocol_failures_are_not_retryable_targets() {
        assert!(
            ProxyError::Socks4Rejected {
                code: Socks4ReplyCode::from_byte(0x5B),
            }
            .is_target_connect_failure()
        );
        for code in [0x5C, 0x5D, 0xFF] {
            assert!(
                !ProxyError::Socks4Rejected {
                    code: Socks4ReplyCode::from_byte(code),
                }
                .is_target_connect_failure()
            );
        }
        assert!(
            !ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks4ReplyVersion {
                version: 0x04
            })
            .is_target_connect_failure()
        );
        assert!(
            !ProxyError::Io {
                protocol: ProxyProtocol::Socks4,
                kind: io::ErrorKind::UnexpectedEof,
                os_code: None,
                message: "transport closed".to_owned(),
            }
            .is_target_connect_failure()
        );
    }

    #[test]
    fn socks4a_wire_format_without_and_with_auth_ignores_password() {
        let machine = Socks4Handshake::new_v4a("target.host", 443, None).unwrap();
        assert_eq!(machine.protocol(), ProxyProtocol::Socks4a);
        let (tx, flushed, consumed, res) = drive_sync(machine, &make_reply(0x5A), 0, 0);
        assert!(flushed);
        assert_eq!(consumed, 8);
        assert!(res.is_ok());
        assert_eq!(tx[0], SOCKS4_VERSION);
        assert_eq!(tx[1], CMD_CONNECT);
        assert_eq!(&tx[2..4], &[0x01, 0xBB]);
        assert_eq!(&tx[4..8], &[0, 0, 0, 1]);
        assert_eq!(tx[8], 0x00);
        assert_eq!(&tx[9..20], b"target.host");
        assert_eq!(tx[20], 0x00);
        assert_eq!(tx.len(), 21);

        let auth = ProxyAuth {
            username: "testuser".into(),
            password: "ignored-in-socks4".into(),
        };
        let machine = Socks4Handshake::new_v4a("host.io", 8080, Some(&auth)).unwrap();
        let (tx, flushed, consumed, res) = drive_sync(machine, &make_reply(0x5A), 1, 1);
        assert!(flushed);
        assert_eq!(consumed, 8);
        assert!(res.is_ok());
        assert_eq!(tx[0], SOCKS4_VERSION);
        assert_eq!(tx[1], CMD_CONNECT);
        assert_eq!(&tx[2..4], &[0x1F, 0x90]);
        assert_eq!(&tx[4..8], &[0, 0, 0, 1]);
        assert_eq!(&tx[8..16], b"testuser");
        assert_eq!(tx[16], 0x00);
        assert_eq!(&tx[17..24], b"host.io");
        assert_eq!(tx[24], 0x00);
        assert_eq!(tx.len(), 25);
    }

    #[test]
    fn socks4_wire_format_and_bound_endpoint_roundtrip() {
        let auth = ProxyAuth {
            username: "alice".into(),
            password: "secret".into(),
        };
        let machine =
            Socks4Handshake::new_v4(Ipv4Addr::new(192, 0, 2, 10), 8080, Some(&auth)).unwrap();
        assert_eq!(machine.protocol(), ProxyProtocol::Socks4);

        let mut server = vec![0x00, 0x5A, 0x01, 0xBB, 203, 0, 113, 9];
        server.extend_from_slice(b"TUNNEL-PAYLOAD");

        let (tx, flushed, consumed, res) = drive_sync(machine, &server, 2, 0);
        assert!(flushed);
        assert_eq!(
            tx,
            [
                SOCKS4_VERSION,
                CMD_CONNECT,
                0x1F,
                0x90,
                192,
                0,
                2,
                10,
                b'a',
                b'l',
                b'i',
                b'c',
                b'e',
                0x00
            ]
        );
        assert_eq!(consumed, 8);
        assert_eq!(&server[consumed..], b"TUNNEL-PAYLOAD");
        assert_eq!(
            res.unwrap(),
            Socks4Reply {
                bound_port: 443,
                bound_addr: Ipv4Addr::new(203, 0, 113, 9),
            }
        );
    }

    #[test]
    fn socks4_reply_codes_and_error_messages() {
        let cases = [
            (0x5B, "request rejected or failed"),
            (0x5C, "identd"),
            (0x5D, "different user-id"),
            (0xFF, "unknown error"),
        ];
        for (code, expected) in cases {
            let machine = Socks4Handshake::new_v4a("example.com", 80, None).unwrap();
            let (_, _, _, res) = drive_sync(machine, &make_reply(code), 0, 1);
            let err = res.unwrap_err();
            assert_eq!(
                err,
                ProxyError::Socks4Rejected {
                    code: Socks4ReplyCode::from_byte(code),
                }
            );
            assert!(
                err.to_string().contains(expected),
                "code 0x{code:02X}: expected `{expected}` in `{err}`"
            );
        }
    }

    #[test]
    fn socks4_rejects_unexpected_reply_version_and_eof_and_nul_inputs() {
        let machine = Socks4Handshake::new_v4a("example.com", 80, None).unwrap();
        let (_, _, _, res) = drive_sync(machine, &[0x04, REPLY_GRANTED, 0, 0, 0, 0, 0, 0], 0, 3);
        let err = res.unwrap_err();
        assert_eq!(
            err,
            ProxyError::SocksProtocol(SocksProtocolKind::UnexpectedSocks4ReplyVersion {
                version: 0x04
            })
        );
        assert!(err.to_string().contains("unexpected reply version"));

        // Immediate EOF and mid-reply EOF.
        for partial in [&b""[..], &[0x00, 0x5A, 0x00, 0x00][..], &[0x04, 0x5A][..]] {
            let machine = Socks4Handshake::new_v4a("example.com", 80, None).unwrap();
            let (_, _, _, res) = drive_sync(machine, partial, 0, 2);
            assert_eq!(
                res.unwrap_err().io_kind(),
                Some(io::ErrorKind::UnexpectedEof)
            );
        }

        // Upfront NUL validation in userid and hostname before any I/O.
        let bad_user = ProxyAuth {
            username: "a\0b".into(),
            password: "ok".into(),
        };
        assert_eq!(
            Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, Some(&bad_user)).err(),
            Some(ProxyError::Socks4UserIdContainsNul)
        );
        assert_eq!(
            Socks4Handshake::new_v4a("example.com", 80, Some(&bad_user)).err(),
            Some(ProxyError::Socks4UserIdContainsNul)
        );
        assert_eq!(
            Socks4Handshake::new_v4a("bad\0host", 80, None).err(),
            Some(ProxyError::Socks4HostnameContainsNul)
        );
        assert_eq!(
            encode_socks4_request(Ipv4Addr::LOCALHOST, 80, b"a\0b"),
            Err(ProxyError::Socks4UserIdContainsNul)
        );
        assert_eq!(
            encode_socks4a_request("bad\0host", 80, b"user"),
            Err(ProxyError::Socks4HostnameContainsNul)
        );
    }

    #[test]
    fn read_hint_tracks_exact_remaining_bytes_and_preserves_trailing_bytes() {
        let mut machine = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        assert_eq!(machine.read_hint(), None);
        let len = match machine.action().unwrap() {
            Socks4Action::Write(buf) => buf.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        machine.advance_tx(len).unwrap();
        assert_eq!(machine.action().unwrap(), Socks4Action::Flush);
        assert_eq!(machine.read_hint(), None);
        machine.on_flushed().unwrap();
        assert_eq!(machine.read_hint(), Some(8));
        assert_eq!(machine.feed(&[]).unwrap(), 0);
        assert_eq!(machine.read_hint(), Some(8));

        let reply_with_tail = [0x00, 0x5A, 0x00, 0x50, 127, 0, 0, 1, b'H', b'I'];
        assert_eq!(machine.feed(&reply_with_tail[..3]).unwrap(), 3);
        assert_eq!(machine.read_hint(), Some(5));
        assert_eq!(machine.feed(&reply_with_tail[3..]).unwrap(), 5);
        assert_eq!(machine.read_hint(), None);
        assert_eq!(
            machine.action().unwrap(),
            Socks4Action::Complete(Socks4Reply {
                bound_port: 80,
                bound_addr: Ipv4Addr::LOCALHOST,
            })
        );
    }

    #[test]
    fn write_zero_and_out_of_phase_calls_poison_machine_cleanly() {
        // Valid WriteZero in Writing state.
        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        let err = m.on_write_zero();
        assert_eq!(err.io_kind(), Some(io::ErrorKind::WriteZero));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));
        // Post-Failed calls stay poisoned with Internal.
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Out-of-phase on_eof in Writing state.
        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));

        // Out-of-phase on_flushed, feed, advance_tx(0), and advance_tx(rem + 1).
        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        assert!(matches!(m.on_flushed(), Err(ProxyError::Internal { .. })));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));

        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        assert!(matches!(m.feed(b"x"), Err(ProxyError::Internal { .. })));

        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        assert!(matches!(m.advance_tx(0), Err(ProxyError::Internal { .. })));

        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        let rem = match m.action().unwrap() {
            Socks4Action::Write(buf) => buf.len(),
            other => panic!("expected Write, got {other:?}"),
        };
        assert!(matches!(
            m.advance_tx(rem + 1),
            Err(ProxyError::Internal { .. })
        ));

        // Out-of-phase on_eof and on_write_zero in Flushing state.
        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        m.advance_tx(rem).unwrap();
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));

        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        m.advance_tx(rem).unwrap();
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Out-of-phase on_write_zero in Reading state.
        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        m.advance_tx(rem).unwrap();
        m.on_flushed().unwrap();
        assert!(matches!(m.on_write_zero(), ProxyError::Internal { .. }));

        // Post-Complete calls poison to Failed with Internal.
        let mut m = Socks4Handshake::new_v4(Ipv4Addr::LOCALHOST, 80, None).unwrap();
        m.advance_tx(rem).unwrap();
        m.on_flushed().unwrap();
        assert_eq!(m.feed(&make_reply(0x5A)).unwrap(), 8);
        assert!(matches!(m.on_eof(), ProxyError::Internal { .. }));
        assert!(matches!(m.action(), Err(ProxyError::Internal { .. })));
    }

    #[test]
    fn parse_reply_validates_version_length_and_bound_endpoint() {
        let parsed = parse_socks4_reply(
            ProxyProtocol::Socks4,
            &[0x00, 0x5A, 0x01, 0xBB, 203, 0, 113, 9],
        )
        .unwrap();
        assert_eq!(parsed.bound_port, 443);
        assert_eq!(parsed.bound_addr, Ipv4Addr::new(203, 0, 113, 9));

        assert!(matches!(
            parse_socks4_reply(ProxyProtocol::Socks4, &[0x00, 0x5A, 0x00]),
            Err(ProxyError::Io {
                kind: io::ErrorKind::UnexpectedEof,
                ..
            })
        ));
        assert!(matches!(
            parse_socks4_reply(ProxyProtocol::Socks4, &[0x04, 0x5A, 0, 0, 0, 0, 0, 0]),
            Err(ProxyError::SocksProtocol(
                SocksProtocolKind::UnexpectedSocks4ReplyVersion { version: 0x04 }
            ))
        ));
    }

    #[cfg(feature = "__fuzz")]
    #[test]
    fn fuzz_harness_chunk_invariance_smoke() {
        use super::fuzz_harness::check_socks4_state_machine_chunk_invariance;

        for is_socks4a in [false, true] {
            check_socks4_state_machine_chunk_invariance(
                is_socks4a,
                Ipv4Addr::new(192, 0, 2, 1),
                "example.test",
                443,
                Some(("user", "pw")),
                b"\x00\x5A\x01\xBB\x0A\x00\x00\x01TUNNEL",
                &[2, 3, 1, 5],
            );
            check_socks4_state_machine_chunk_invariance(
                is_socks4a,
                Ipv4Addr::LOCALHOST,
                "example.test",
                80,
                None,
                b"\x00\x5B\x00\x00\x00\x00\x00\x00",
                &[1, 2, 5],
            );
        }
    }
}
