//! PROXY protocol header reading, matching go-proxyproto v0.16.0's `Read`
//! over Go's `bufio.Reader`.
//!
//! go-proxyproto: github.com/pires/go-proxyproto@v0.16.0; bufio / io /
//! encoding/binary: Go 1.27.0 (`$(go env GOROOT)/src`).
//!
//! ## References
//! - `Read`: header.go:277-312 (Peek 1, 5, 12; EOF = `ErrNoProxyProtocol`)
//! - Error texts: header.go:27-58
//! - `parseVersion1`: v1.go:48-197 (ReadByte loop 92-113, the token checks
//!   115-154, UNKNOWN 164-168, addresses and ports 170-195)
//! - `parseV1PortNumber`: v1.go:268-282; `parseV1IPAddress`: v1.go:284-316
//!   (`V1AcceptIPv4InTCP6` left at its default `false`, v1.go:38)
//! - `parseVersion2`: v2.go:81-226; `MaxV2HeaderSize` = 4096: v2.go:28;
//!   `validateLength`: v2.go:303-314; `newIPAddr`: v2.go:332-340
//! - Commands: version_cmd.go:8-20; families: addr_proto.go:7-62
//! - `TCPAddrs`: header.go:144-151
//! - bufio: `fill` bufio.go:99, `Peek` :143, `Discard` :177, `Read` :216,
//!   `ReadByte` :267, `Buffered` :336; io: `ReadAtLeast` / `ReadFull`
//!   io.go:329-355, `LimitedReader.Read` io.go:472; `binary.Read`
//!   binary.go:258 (an `io.ReadFull` of the value's size)
//!
//! ## The buffered reader
//!
//! `R` stands for Go's `bufio.NewReader(conn)`: its `poll_fill_buf` must
//! return every buffered byte and read from the connection only when the
//! buffer is empty, as tokio's `BufReader` does. The edge uses
//! `BufReader::with_capacity(4096, conn)` (Go's default size), so the
//! reads from the connection are Go's: the oracle records how many bytes
//! Go pulled from the connection and how many it consumed from bufio, and
//! this reader pulls and consumes the same (tests/proxyproto_read.rs).
//!
//! Two of Go's behaviours depend on that:
//! - the v1 line must already be buffered when its first 5 bytes are: after
//!   each byte, an empty buffer is `ErrCantReadVersion1Header` (v1.go:107),
//!   never a wait. So [`Src::buffered`] mirrors `bufio.Buffered()` exactly.
//! - everything else waits for more bytes, so a header cut short ends with
//!   the connection's own error: a read timeout is [`ReadError::Timeout`]
//!   (the edge's `slow_header`), EOF and the rest [`ReadError::Other`]
//!   (`no_header`). Go's edge tells them apart with `errors.As(err,
//!   &net.Error) && Timeout()` through every `%w`; here
//!   `io::ErrorKind::TimedOut` from `R` is the timeout. An edge that bounds
//!   the read with `tokio::time::timeout` maps the elapsed deadline to
//!   `slow_header` itself.
//!
//! The one difference: Go's `Peek` keeps the signature in bufio. When it
//! arrives split across reads, `AsyncBufRead` can't hold more than one
//! read without consuming it, so this reader moves the split signature
//! (at most 12 bytes) into its own buffer. After a header is read the
//! consumption is Go's to the byte; only after an error in the signature
//! stage (no PROXY signature, EOF or a timeout before 12 bytes) has this
//! reader consumed bytes that Go would have left in bufio. Every caller in
//! Portcullis closes the connection on any error.
//!
//! The TLVs are read and dropped (nothing in Portcullis reads them), and a
//! Unix-family header's names are not kept (`src` / `dst` are `None`).

use std::fmt;
use std::future::poll_fn;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::pin::Pin;
use std::task::Poll;

use tokio::io::AsyncBufRead;

/// SIGV1: header.go:23.
const SIGV1: [u8; 5] = *b"PROXY";

/// SIGV2: header.go:25.
const SIGV2: [u8; 12] = [
    0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A,
];

/// `MaxV2HeaderSize` at its default: v2.go:28.
const MAX_V2_HEADER_SIZE: u16 = 4096;

/// The v1 line's limit: v1.go:92, 103.
const V1_MAX: usize = 107;

// Error texts: header.go:27-56.
const ERR_CANT_READ_V1: &str = "proxyproto: can't read version 1 header";
const ERR_V1_TOO_LONG: &str = "proxyproto: version 1 header must be 107 bytes or less";
const ERR_V1_CRLF: &str = "proxyproto: version 1 header is invalid, must end with \\r\\n";
const ERR_CANT_READ_CMD: &str = "proxyproto: can't read proxy protocol version and command";
const ERR_CANT_READ_AFP: &str = "proxyproto: can't read address family or protocol";
const ERR_CANT_READ_LENGTH: &str = "proxyproto: can't read length";
const ERR_NO_PROXY: &str = "proxyproto: proxy protocol signature not present";
const ERR_UNSUPPORTED_CMD: &str = "proxyproto: unsupported proxy protocol version and command";
const ERR_UNSUPPORTED_AFP: &str = "proxyproto: unsupported address family and protocol";
const ERR_INVALID_LENGTH: &str = "proxyproto: invalid length";
const ERR_INVALID_ADDRESS: &str = "proxyproto: invalid address";
const ERR_INVALID_PORT: &str = "proxyproto: invalid port number";

/// Go `ProtocolVersionAndCommand` after parsing: only the supported
/// commands (version_cmd.go:8-20). v1 sets PROXY, or LOCAL for UNKNOWN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Command {
    /// `LOCAL` (0x20).
    Local,
    /// `PROXY` (0x21).
    Proxy,
}

impl Command {
    /// The wire byte.
    pub fn byte(self) -> u8 {
        match self {
            Command::Local => 0x20,
            Command::Proxy => 0x21,
        }
    }

    /// Go `IsProxy` (version_cmd.go:30).
    pub fn is_proxy(self) -> bool {
        self == Command::Proxy
    }

    /// Go `IsLocal` (version_cmd.go:24).
    pub fn is_local(self) -> bool {
        self == Command::Local
    }

    /// `supportedCommand` (version_cmd.go:17).
    fn from_byte(b: u8) -> Option<Command> {
        match b {
            0x20 => Some(Command::Local),
            0x21 => Some(Command::Proxy),
            _ => None,
        }
    }
}

/// Go `AddressFamilyAndProtocol` after parsing: only the values of
/// `supportedTransportProtocol` (addr_proto.go:7-32).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    /// `UNSPEC` (0x00).
    Unspec,
    /// `TCPv4` (0x11).
    TcpV4,
    /// `UDPv4` (0x12).
    UdpV4,
    /// `TCPv6` (0x21).
    TcpV6,
    /// `UDPv6` (0x22).
    UdpV6,
    /// `UnixStream` (0x31).
    UnixStream,
    /// `UnixDatagram` (0x32).
    UnixDatagram,
}

impl Transport {
    /// The wire byte.
    pub fn byte(self) -> u8 {
        match self {
            Transport::Unspec => 0x00,
            Transport::TcpV4 => 0x11,
            Transport::UdpV4 => 0x12,
            Transport::TcpV6 => 0x21,
            Transport::UdpV6 => 0x22,
            Transport::UnixStream => 0x31,
            Transport::UnixDatagram => 0x32,
        }
    }

    fn from_byte(b: u8) -> Option<Transport> {
        Some(match b {
            0x00 => Transport::Unspec,
            0x11 => Transport::TcpV4,
            0x12 => Transport::UdpV4,
            0x21 => Transport::TcpV6,
            0x22 => Transport::UdpV6,
            0x31 => Transport::UnixStream,
            0x32 => Transport::UnixDatagram,
            _ => return None,
        })
    }

    /// Go `IsStream` (addr_proto.go:50).
    pub fn is_stream(self) -> bool {
        self.byte() & 0x0F == 0x01
    }

    /// Go `IsDatagram` (addr_proto.go:55).
    pub fn is_datagram(self) -> bool {
        self.byte() & 0x0F == 0x02
    }

    /// The address block `validateLength` (v2.go:303) asks for and
    /// `parseVersion2` reads (`_addr4`, `_addr6`, `_addrUnix`: v2.go:63-79).
    fn block_len(self) -> u16 {
        match self.byte() >> 4 {
            1 => 12,
            2 => 36,
            3 => 216,
            _ => 0,
        }
    }
}

/// The parsed header: Go's `Header` without the TLVs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Header {
    /// 1 or 2.
    pub version: u8,
    pub command: Command,
    pub transport: Transport,
    /// Go's `SourceAddr` when it is a `*net.TCPAddr` / `*net.UDPAddr`
    /// (IPv4 families as V4, IPv6 families as V6, v4-mapped kept); `None`
    /// for no address and for Unix names.
    pub src: Option<SocketAddr>,
    /// Go's `DestinationAddr`, as `src`.
    pub dst: Option<SocketAddr>,
}

impl Header {
    /// Go `TCPAddrs` (header.go:144): both addresses when the transport is
    /// a stream and both are TCP addresses (so never for UnixStream).
    pub fn tcp_addrs(&self) -> Option<(SocketAddr, SocketAddr)> {
        if !self.transport.is_stream() {
            return None;
        }
        match (self.src, self.dst) {
            (Some(s), Some(d)) => Some((s, d)),
            _ => None,
        }
    }
}

/// How `Read` failed, as the edge tells it apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReadError {
    /// A read from the connection timed out (`io::ErrorKind::TimedOut`),
    /// wherever Go wraps it: the edge's `slow_header`.
    Timeout,
    /// Anything else, with Go's error text (an I/O error other than EOF
    /// carries Rust's text for it): the edge's `no_header`.
    Other(String),
}

impl fmt::Display for ReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReadError::Timeout => f.write_str("i/o timeout"),
            ReadError::Other(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for ReadError {}

/// A short read, as Go's readers report it.
#[derive(Debug)]
enum Fail {
    /// `io.EOF`.
    Eof,
    /// `io.ErrUnexpectedEOF` (`io.ReadFull` after a partial read).
    UnexpectedEof,
    /// The connection's error.
    Io(io::Error),
}

impl Fail {
    /// The error as returned unwrapped.
    fn raw(self) -> ReadError {
        match self {
            Fail::Eof => ReadError::Other("EOF".to_string()),
            Fail::UnexpectedEof => ReadError::Other("unexpected EOF".to_string()),
            Fail::Io(e) if e.kind() == io::ErrorKind::TimedOut => ReadError::Timeout,
            Fail::Io(e) => ReadError::Other(e.to_string()),
        }
    }

    /// `fmt.Errorf("%w: %w", sentinel, err)`: errors.As still finds a
    /// timeout inside.
    fn wrap(self, sentinel: &str) -> ReadError {
        match self.raw() {
            ReadError::Timeout => ReadError::Timeout,
            ReadError::Other(t) => ReadError::Other(format!("{sentinel}: {t}")),
        }
    }
}

fn other(s: &str) -> ReadError {
    ReadError::Other(s.to_string())
}

/// Polls `r`'s buffer once (reading from the connection only when it is
/// empty), lets `f` look at the buffered bytes and consume a prefix of
/// them, and returns how many stay buffered with `f`'s value.
async fn with_buf<R, T, F>(r: &mut R, mut f: F) -> io::Result<(usize, T)>
where
    R: AsyncBufRead + Unpin + ?Sized,
    F: FnMut(&[u8]) -> (usize, T),
{
    poll_fn(|cx| {
        let mut pin = Pin::new(&mut *r);
        let buf = match pin.as_mut().poll_fill_buf(cx) {
            Poll::Ready(Ok(b)) => b,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        };
        let len = buf.len();
        let (used, t) = f(buf);
        let used = used.min(len);
        pin.consume(used);
        Poll::Ready(Ok((len.saturating_sub(used), t)))
    })
    .await
}

enum Peeked {
    Eof,
    /// The first n bytes, left in `R`.
    Direct([u8; 12]),
    /// This many bytes moved into the signature buffer.
    Took(usize),
}

/// Go's bufio.Reader over `R`: `R`'s buffer plus the split signature
/// moved out of it (`sig[pos..len]`, logically still unread).
struct Src<'a, R: ?Sized> {
    r: &'a mut R,
    sig: [u8; 12],
    sig_len: usize,
    sig_pos: usize,
    /// `R`'s buffered bytes as of the last poll, minus those consumed.
    r_avail: usize,
}

impl<R: AsyncBufRead + Unpin + ?Sized> Src<'_, R> {
    /// `bufio.Reader.Buffered` (bufio.go:336).
    fn buffered(&self) -> usize {
        self.sig_len
            .saturating_sub(self.sig_pos)
            .saturating_add(self.r_avail)
    }

    /// `bufio.Reader.Peek(n)` for n ≤ 12 before anything is consumed
    /// (bufio.go:143): fills until n bytes are buffered; a short buffer
    /// returns the read error (EOF included).
    async fn peek(&mut self, n: usize) -> Result<[u8; 12], Fail> {
        loop {
            if self.sig_len >= n {
                return Ok(self.sig);
            }
            let have = self.sig_len;
            let sig = &mut self.sig;
            let (avail, got) = with_buf(&mut *self.r, |b| {
                if b.is_empty() {
                    return (0, Peeked::Eof);
                }
                if have == 0 && b.len() >= n {
                    let mut a = [0u8; 12];
                    if let (Some(d), Some(s)) = (a.get_mut(..n), b.get(..n)) {
                        d.copy_from_slice(s);
                    }
                    return (0, Peeked::Direct(a));
                }
                let take = n.saturating_sub(have).min(b.len());
                if let (Some(d), Some(s)) =
                    (sig.get_mut(have..have.saturating_add(take)), b.get(..take))
                {
                    d.copy_from_slice(s);
                }
                (take, Peeked::Took(take))
            })
            .await
            .map_err(Fail::Io)?;
            self.r_avail = avail;
            match got {
                Peeked::Eof => return Err(Fail::Eof),
                Peeked::Direct(a) => return Ok(a),
                Peeked::Took(t) => self.sig_len = self.sig_len.saturating_add(t),
            }
        }
    }

    /// `bufio.Reader.ReadByte` (bufio.go:267).
    async fn read_byte(&mut self) -> Result<u8, Fail> {
        if self.sig_pos < self.sig_len {
            let b = self.sig.get(self.sig_pos).copied().unwrap_or(0);
            self.sig_pos = self.sig_pos.saturating_add(1);
            return Ok(b);
        }
        let (avail, got) = with_buf(&mut *self.r, |b| match b.first() {
            Some(&c) => (1, Some(c)),
            None => (0, None),
        })
        .await
        .map_err(Fail::Io)?;
        self.r_avail = avail;
        got.ok_or(Fail::Eof)
    }

    /// Reads n bytes into `sink`: `io.ReadFull` (io.go:329-355; EOF after
    /// nothing, unexpected EOF after a part, the error as it came) when
    /// `full`, `bufio.Reader.Discard` (bufio.go:177; EOF either way)
    /// otherwise.
    async fn read_n(
        &mut self,
        n: usize,
        full: bool,
        // Send: `read`'s future holds it across awaits, and the edge
        // reads headers in spawned tasks.
        sink: &mut (dyn FnMut(&[u8]) + Send),
    ) -> Result<(), Fail> {
        let mut got = 0usize;
        while got < n {
            if self.sig_pos < self.sig_len {
                let take = n
                    .saturating_sub(got)
                    .min(self.sig_len.saturating_sub(self.sig_pos));
                if let Some(s) = self
                    .sig
                    .get(self.sig_pos..self.sig_pos.saturating_add(take))
                {
                    sink(s);
                }
                self.sig_pos = self.sig_pos.saturating_add(take);
                got = got.saturating_add(take);
                continue;
            }
            let want = n.saturating_sub(got);
            let (avail, took) = with_buf(&mut *self.r, |b| {
                let take = want.min(b.len());
                if let Some(s) = b.get(..take) {
                    sink(s);
                }
                (take, take)
            })
            .await
            .map_err(Fail::Io)?;
            self.r_avail = avail;
            if took == 0 {
                return Err(if full && got > 0 {
                    Fail::UnexpectedEof
                } else {
                    Fail::Eof
                });
            }
            got = got.saturating_add(took);
        }
        Ok(())
    }
}

/// Go `proxyproto.Read` (header.go:277) on the buffered reader `r`.
///
/// On success exactly the header's bytes are consumed; what follows stays
/// in `r` for the caller.
pub async fn read<R: AsyncBufRead + Unpin + ?Sized>(r: &mut R) -> Result<Header, ReadError> {
    let mut src = Src {
        r,
        sig: [0; 12],
        sig_len: 0,
        sig_pos: 0,
        r_avail: 0,
    };
    let peek_err = |f: Fail| match f {
        Fail::Eof => other(ERR_NO_PROXY),
        f => f.raw(),
    };
    // header.go:279-285
    let b1 = src.peek(1).await.map_err(peek_err)?;
    if b1.first() == SIGV1.first() || b1.first() == SIGV2.first() {
        // header.go:288-297
        let sig = src.peek(5).await.map_err(peek_err)?;
        if sig.get(..5) == Some(&SIGV1[..]) {
            return parse_v1(&mut src).await;
        }
        // header.go:299-308
        let sig = src.peek(12).await.map_err(peek_err)?;
        if sig == SIGV2 {
            return parse_v2(&mut src).await;
        }
    }
    Err(other(ERR_NO_PROXY))
}

/// Go `parseVersion1` (v1.go:48).
async fn parse_v1<R: AsyncBufRead + Unpin + ?Sized>(
    src: &mut Src<'_, R>,
) -> Result<Header, ReadError> {
    // v1.go:92-113
    let mut buf: Vec<u8> = Vec::with_capacity(V1_MAX);
    loop {
        let b = src
            .read_byte()
            .await
            .map_err(|f| f.wrap(ERR_CANT_READ_V1))?;
        buf.push(b);
        if b == b'\n' {
            break;
        }
        if buf.len() == V1_MAX {
            return Err(other(ERR_V1_TOO_LONG));
        }
        if src.buffered() == 0 {
            return Err(other(ERR_CANT_READ_V1));
        }
    }
    // v1.go:116-118 (buf holds at least "PROXY" and '\n')
    let n = buf.len();
    if n < 2 || buf.get(n.saturating_sub(2)) != Some(&b'\r') {
        return Err(other(ERR_V1_CRLF));
    }
    // v1.go:125-128
    let line = buf.get(..n.saturating_sub(2)).unwrap_or_default();
    let tokens: Vec<&[u8]> = line.split(|&c| c == b' ').collect();
    if tokens.first().copied() != Some(&b"PROXY"[..]) {
        return Err(other(ERR_CANT_READ_V1));
    }
    // v1.go:131-146
    let transport = match tokens.get(1).copied() {
        None => return Err(other(ERR_CANT_READ_AFP)),
        Some(b"TCP4") => Transport::TcpV4,
        Some(b"TCP6") => Transport::TcpV6,
        Some(b"UNKNOWN") => Transport::Unspec,
        Some(_) => return Err(other(ERR_CANT_READ_AFP)),
    };
    // v1.go:164-168
    if transport == Transport::Unspec {
        return Ok(Header {
            version: 1,
            command: Command::Local,
            transport,
            src: None,
            dst: None,
        });
    }
    // v1.go:152-154
    let [_, _, s_ip, d_ip, s_port, d_port] = tokens.as_slice() else {
        return Err(other(ERR_CANT_READ_AFP));
    };
    // v1.go:171-194
    let s_ip = parse_v1_ip(transport, s_ip)?;
    let d_ip = parse_v1_ip(transport, d_ip)?;
    let s_port = parse_v1_port(s_port)?;
    let d_port = parse_v1_port(d_port)?;
    Ok(Header {
        version: 1,
        command: Command::Proxy,
        transport,
        src: Some(socket_addr(s_ip, s_port)),
        dst: Some(socket_addr(d_ip, d_port)),
    })
}

fn socket_addr(ip: IpAddr, port: u16) -> SocketAddr {
    match ip {
        IpAddr::V4(v4) => SocketAddr::V4(SocketAddrV4::new(v4, port)),
        IpAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(v6, port, 0, 0)),
    }
}

/// Go `parseV1PortNumber` (v1.go:268).
fn parse_v1_port(s: &[u8]) -> Result<u16, ReadError> {
    if s.len() > 1 && s.first() == Some(&b'0') {
        return Err(other(ERR_INVALID_PORT));
    }
    match crate::strconv::parse_uint(s, 10, 16) {
        Ok(v) => u16::try_from(v).map_err(|_| other(ERR_INVALID_PORT)),
        Err(e) => Err(ReadError::Other(format!("{ERR_INVALID_PORT}: {e}"))),
    }
}

/// Go `parseV1IPAddress` (v1.go:284).
fn parse_v1_ip(transport: Transport, s: &[u8]) -> Result<IpAddr, ReadError> {
    let a = crate::netip::parse_addr_bytes(s)
        .map_err(|e| ReadError::Other(format!("{ERR_INVALID_ADDRESS}: {e}")))?;
    if a.zone.is_some() {
        return Err(other(ERR_INVALID_ADDRESS));
    }
    match (transport, a.ip) {
        (Transport::TcpV4, ip @ IpAddr::V4(_)) | (Transport::TcpV6, ip @ IpAddr::V6(_)) => Ok(ip),
        _ => Err(other(ERR_INVALID_ADDRESS)),
    }
}

/// Go `parseVersion2` (v2.go:81).
async fn parse_v2<R: AsyncBufRead + Unpin + ?Sized>(
    src: &mut Src<'_, R>,
) -> Result<Header, ReadError> {
    // v2.go:83-87: the signature (peeked, so never short)
    for _ in 0..12 {
        src.read_byte()
            .await
            .map_err(|f| f.wrap(ERR_CANT_READ_CMD))?;
    }
    // v2.go:93-100
    let b13 = src
        .read_byte()
        .await
        .map_err(|f| f.wrap(ERR_CANT_READ_CMD))?;
    let command = Command::from_byte(b13).ok_or_else(|| other(ERR_UNSUPPORTED_CMD))?;
    // v2.go:103-128
    let b14 = src
        .read_byte()
        .await
        .map_err(|f| f.wrap(ERR_CANT_READ_AFP))?;
    let mut transport = Transport::from_byte(b14).ok_or_else(|| other(ERR_UNSUPPORTED_AFP))?;
    if transport == Transport::Unspec && command != Command::Local {
        return Err(other(ERR_UNSUPPORTED_AFP));
    }
    // v2.go:131-134
    let mut lb = [0u8; 2];
    let mut at = 0usize;
    src.read_n(2, true, &mut |s: &[u8]| {
        for &c in s {
            if let Some(d) = lb.get_mut(at) {
                *d = c;
            }
            at = at.saturating_add(1);
        }
    })
    .await
    .map_err(|f| f.wrap(ERR_CANT_READ_LENGTH))?;
    let length = u16::from_be_bytes(lb);

    let header = |transport, src, dst| Header {
        version: 2,
        command,
        transport,
        src,
        dst,
    };
    // v2.go:136-160: validateLength (v2.go:303) = length ≥ the block
    let block = transport.block_len();
    if length < block {
        if command == Command::Local {
            if length > MAX_V2_HEADER_SIZE {
                return Err(other(ERR_INVALID_LENGTH));
            }
            src.read_n(usize::from(length), false, &mut |_| {})
                .await
                .map_err(|f| f.wrap(ERR_INVALID_LENGTH))?;
            transport = Transport::Unspec;
            return Ok(header(transport, None, None));
        }
        return Err(other(ERR_INVALID_LENGTH));
    }
    // v2.go:164-170
    if length == 0 {
        return Ok(header(transport, None, None));
    }
    if length > MAX_V2_HEADER_SIZE {
        return Err(other(ERR_INVALID_LENGTH));
    }
    // v2.go:178-213: the address block (length ≥ block, so the
    // LimitedReader never cuts it)
    let mut blk = [0u8; 216];
    let mut at = 0usize;
    src.read_n(usize::from(block), true, &mut |s: &[u8]| {
        for &c in s {
            if let Some(d) = blk.get_mut(at) {
                *d = c;
            }
            at = at.saturating_add(1);
        }
    })
    .await
    .map_err(|f| f.wrap(ERR_INVALID_ADDRESS))?;
    let (s, d) = addrs(transport, &blk);

    // v2.go:216-223: the TLVs, io.ReadFull through the LimitedReader. EOF
    // before any byte leaves N > 0: ErrInvalidLength; a partial read is
    // io.ErrUnexpectedEOF, returned as it is.
    let rest = usize::from(length.saturating_sub(block));
    match src.read_n(rest, true, &mut |_| {}).await {
        Ok(()) => {}
        Err(Fail::Eof) => return Err(other(ERR_INVALID_LENGTH)),
        Err(f) => return Err(f.raw()),
    }
    Ok(header(transport, s, d))
}

/// `newIPAddr` (v2.go:332) over `_addr4` / `_addr6` (v2.go:63-74): src,
/// dst, src port, dst port, big-endian. Unix names aren't kept.
fn addrs(transport: Transport, b: &[u8; 216]) -> (Option<SocketAddr>, Option<SocketAddr>) {
    if !(transport.is_stream() || transport.is_datagram()) {
        return (None, None);
    }
    let port = |i: usize| -> u16 {
        let hi = b.get(i).copied().unwrap_or(0);
        let lo = b.get(i.saturating_add(1)).copied().unwrap_or(0);
        u16::from_be_bytes([hi, lo])
    };
    let v4 = |i: usize| -> Ipv4Addr {
        let mut a = [0u8; 4];
        if let Some(s) = b.get(i..i.saturating_add(4)) {
            a.copy_from_slice(s);
        }
        Ipv4Addr::from(a)
    };
    let v6 = |i: usize| -> Ipv6Addr {
        let mut a = [0u8; 16];
        if let Some(s) = b.get(i..i.saturating_add(16)) {
            a.copy_from_slice(s);
        }
        Ipv6Addr::from(a)
    };
    match transport.byte() >> 4 {
        1 => (
            Some(socket_addr(IpAddr::V4(v4(0)), port(8))),
            Some(socket_addr(IpAddr::V4(v4(4)), port(10))),
        ),
        2 => (
            Some(socket_addr(IpAddr::V6(v6(0)), port(32))),
            Some(socket_addr(IpAddr::V6(v6(16)), port(34))),
        ),
        _ => (None, None),
    }
}
