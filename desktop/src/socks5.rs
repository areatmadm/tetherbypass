//! Minimal SOCKS5 client (RFC 1928): no-auth greeting, CONNECT, UDP ASSOCIATE
//! and the UDP request header. The byte-level encode/decode functions are pure
//! so they can be unit tested; the async helpers drive them over any stream.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use anyhow::{anyhow, bail, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const VERSION: u8 = 0x05;
pub const METHOD_NO_AUTH: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_UDP_ASSOCIATE: u8 = 0x03;
pub const ATYP_V4: u8 = 0x01;
pub const ATYP_DOMAIN: u8 = 0x03;
pub const ATYP_V6: u8 = 0x04;

/// Largest SOCKS5 UDP header we ever emit (RSV RSV FRAG ATYP + IPv6 + port).
pub const MAX_UDP_HEADER: usize = 4 + 16 + 2;

/// Client greeting offering only "no authentication".
pub fn greeting() -> [u8; 3] {
    [VERSION, 1, METHOD_NO_AUTH]
}

/// Validate the server's method selection reply.
pub fn check_method_reply(reply: [u8; 2]) -> Result<()> {
    if reply[0] != VERSION {
        bail!(
            "SOCKS5 서버가 아닙니다 (버전 바이트 0x{:02x}). 폰 앱의 포트가 맞는지 확인하세요.",
            reply[0]
        );
    }
    match reply[1] {
        METHOD_NO_AUTH => Ok(()),
        0xff => bail!("SOCKS5 서버가 무인증 방식을 거부했습니다 (0xFF)."),
        m => bail!("SOCKS5 서버가 지원하지 않는 인증 방식(0x{m:02x})을 선택했습니다."),
    }
}

/// Append `ATYP ADDR PORT` for an IP socket address.
pub fn encode_addr(addr: &SocketAddr, out: &mut Vec<u8>) {
    match addr.ip() {
        IpAddr::V4(ip) => {
            out.push(ATYP_V4);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(ATYP_V6);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
}

/// `VER CMD RSV ATYP ADDR PORT`
pub fn encode_request(cmd: u8, addr: &SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 16 + 2);
    out.extend_from_slice(&[VERSION, cmd, 0x00]);
    encode_addr(addr, &mut out);
    out
}

/// Human readable (Korean) text for a SOCKS5 reply code.
pub fn reply_text(code: u8) -> &'static str {
    match code {
        0x00 => "성공",
        0x01 => "일반 SOCKS 서버 오류",
        0x02 => "규칙에 의해 연결이 허용되지 않음",
        0x03 => "네트워크에 도달할 수 없음",
        0x04 => "호스트에 도달할 수 없음",
        0x05 => "연결 거부됨",
        0x06 => "TTL 만료",
        0x07 => "지원하지 않는 명령",
        0x08 => "지원하지 않는 주소 유형",
        _ => "알 수 없는 오류 코드",
    }
}

/// The proxy answered a request with a non-zero REP code. Kept as a typed
/// error so callers can tell "the proxy is overloaded" (0x01) from "the
/// destination is unreachable" (0x03..0x05) without parsing text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplyError(pub u8);

impl std::fmt::Display for ReplyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "프록시가 요청을 거부했습니다: {} (0x{:02x})", reply_text(self.0), self.0)
    }
}

impl std::error::Error for ReplyError {}

/// Address carried in a reply or UDP header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Addr {
    Ip(SocketAddr),
    Domain(String, u16),
}

impl Addr {
    pub fn as_ip(&self) -> Option<SocketAddr> {
        match self {
            Addr::Ip(a) => Some(*a),
            Addr::Domain(..) => None,
        }
    }
}

impl std::fmt::Display for Addr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Addr::Ip(a) => write!(f, "{a}"),
            Addr::Domain(d, p) => write!(f, "{d}:{p}"),
        }
    }
}

/// Decode `ATYP ADDR PORT` from the start of `buf`.
/// Returns `Ok(None)` when more bytes are needed, otherwise the address and
/// the number of bytes consumed.
pub fn decode_addr(buf: &[u8]) -> Result<Option<(Addr, usize)>> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    match atyp {
        ATYP_V4 => {
            if buf.len() < 1 + 4 + 2 {
                return Ok(None);
            }
            let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
            let port = u16::from_be_bytes([buf[5], buf[6]]);
            Ok(Some((Addr::Ip(SocketAddr::new(ip.into(), port)), 7)))
        }
        ATYP_V6 => {
            if buf.len() < 1 + 16 + 2 {
                return Ok(None);
            }
            let mut o = [0u8; 16];
            o.copy_from_slice(&buf[1..17]);
            let port = u16::from_be_bytes([buf[17], buf[18]]);
            Ok(Some((
                Addr::Ip(SocketAddr::new(Ipv6Addr::from(o).into(), port)),
                19,
            )))
        }
        ATYP_DOMAIN => {
            let Some(&len) = buf.get(1) else {
                return Ok(None);
            };
            let len = len as usize;
            if buf.len() < 2 + len + 2 {
                return Ok(None);
            }
            let name = String::from_utf8_lossy(&buf[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([buf[2 + len], buf[3 + len]]);
            Ok(Some((Addr::Domain(name, port), 2 + len + 2)))
        }
        other => bail!("SOCKS5 응답의 주소 유형(0x{other:02x})을 알 수 없습니다."),
    }
}

/// Append the SOCKS5 UDP request header (`RSV RSV FRAG ATYP ADDR PORT`).
pub fn encode_udp_header(dst: &SocketAddr, out: &mut Vec<u8>) {
    out.extend_from_slice(&[0x00, 0x00, 0x00]);
    encode_addr(dst, out);
}

/// Split a datagram received from the relay into (remote address, payload).
/// Fragmented datagrams (FRAG != 0) are rejected, as RFC 1928 allows.
pub fn decode_udp_packet(buf: &[u8]) -> Result<(Addr, &[u8])> {
    if buf.len() < 4 {
        bail!("SOCKS5 UDP 데이터그램이 너무 짧습니다 ({} 바이트).", buf.len());
    }
    if buf[2] != 0 {
        bail!("SOCKS5 UDP 조각(FRAG={})은 지원하지 않습니다.", buf[2]);
    }
    match decode_addr(&buf[3..])? {
        Some((addr, used)) => Ok((addr, &buf[3 + used..])),
        None => bail!("SOCKS5 UDP 헤더가 잘렸습니다."),
    }
}

/// RFC 1928 lets the server answer UDP ASSOCIATE with an unspecified
/// BND.ADDR ("use the address you reached me on"). Substitute the proxy host.
pub fn fix_relay_addr(bnd: SocketAddr, proxy: SocketAddr) -> SocketAddr {
    if bnd.ip().is_unspecified() {
        SocketAddr::new(proxy.ip(), bnd.port())
    } else {
        bnd
    }
}

/// Send the greeting and check the method selection.
pub async fn handshake<S>(stream: &mut S) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&greeting())
        .await
        .context("SOCKS5 인사 전송 실패")?;
    let mut reply = [0u8; 2];
    stream
        .read_exact(&mut reply)
        .await
        .context("SOCKS5 인사 응답을 받지 못했습니다")?;
    check_method_reply(reply)
}

/// Send a request and read the reply; returns BND.ADDR:BND.PORT.
pub async fn request<S>(stream: &mut S, cmd: u8, addr: &SocketAddr) -> Result<Addr>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    stream
        .write_all(&encode_request(cmd, addr))
        .await
        .context("SOCKS5 요청 전송 실패")?;

    let mut head = [0u8; 4];
    stream
        .read_exact(&mut head)
        .await
        .context("SOCKS5 요청 응답을 받지 못했습니다")?;
    if head[0] != VERSION {
        bail!("SOCKS5 응답의 버전 바이트가 잘못되었습니다 (0x{:02x}).", head[0]);
    }
    if head[1] != 0x00 {
        return Err(ReplyError(head[1]).into());
    }
    // Read the variable-length bound address.
    let mut buf = vec![head[3]];
    let rest = match head[3] {
        ATYP_V4 => 4 + 2,
        ATYP_V6 => 16 + 2,
        ATYP_DOMAIN => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await.context("SOCKS5 응답이 잘렸습니다")?;
            buf.push(len[0]);
            len[0] as usize + 2
        }
        other => bail!("SOCKS5 응답의 주소 유형(0x{other:02x})을 알 수 없습니다."),
    };
    let start = buf.len();
    buf.resize(start + rest, 0);
    stream
        .read_exact(&mut buf[start..])
        .await
        .context("SOCKS5 응답이 잘렸습니다")?;
    match decode_addr(&buf)? {
        Some((addr, _)) => Ok(addr),
        None => Err(anyhow!("SOCKS5 응답 주소를 해석하지 못했습니다.")),
    }
}

/// Greeting + CONNECT. On success the stream carries the tunnelled bytes.
pub async fn connect<S>(stream: &mut S, dst: &SocketAddr) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    handshake(stream).await?;
    request(stream, CMD_CONNECT, dst).await.map(|_| ())
}

/// UDP ASSOCIATE on an already greeted stream. `client_udp` is the address the
/// client will send datagrams from (0.0.0.0:0 is allowed by the RFC).
/// Returns the relay address with an unspecified BND.ADDR already replaced by
/// the proxy host.
pub async fn udp_associate<S>(
    stream: &mut S,
    client_udp: &SocketAddr,
    proxy: SocketAddr,
) -> Result<(SocketAddr, Addr)>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let bnd = request(stream, CMD_UDP_ASSOCIATE, client_udp).await?;
    let Some(ip) = bnd.as_ip() else {
        bail!("프록시가 UDP 릴레이 주소를 도메인({bnd})으로 알려줬습니다. IP 주소만 지원합니다.");
    };
    if ip.port() == 0 {
        bail!("프록시가 UDP 릴레이 포트를 0으로 알려줬습니다.");
    }
    Ok((fix_relay_addr(ip, proxy), bnd))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    #[test]
    fn greeting_bytes() {
        assert_eq!(greeting(), [5, 1, 0]);
        assert!(check_method_reply([5, 0]).is_ok());
        assert!(check_method_reply([5, 0xff]).is_err());
        assert!(check_method_reply([5, 2]).is_err());
        assert!(check_method_reply([4, 0]).is_err());
        assert!(check_method_reply([b'H', b'T']).is_err());
    }

    #[test]
    fn request_encoding_v4() {
        let req = encode_request(CMD_CONNECT, &sa("1.2.3.4:443"));
        assert_eq!(req, vec![5, 1, 0, 1, 1, 2, 3, 4, 0x01, 0xbb]);
    }

    #[test]
    fn request_encoding_v6() {
        let req = encode_request(CMD_UDP_ASSOCIATE, &sa("[2001:db8::1]:53"));
        assert_eq!(req.len(), 4 + 16 + 2);
        assert_eq!(&req[..4], &[5, 3, 0, 4]);
        assert_eq!(&req[4..6], &[0x20, 0x01]);
        assert_eq!(&req[20..], &[0, 53]);
    }

    #[test]
    fn addr_decoding() {
        let (a, n) = decode_addr(&[1, 10, 0, 0, 1, 0x1f, 0x90, 99]).unwrap().unwrap();
        assert_eq!(a, Addr::Ip(sa("10.0.0.1:8080")));
        assert_eq!(n, 7);

        // incomplete inputs ask for more data instead of failing
        assert!(decode_addr(&[]).unwrap().is_none());
        assert!(decode_addr(&[1, 10, 0]).unwrap().is_none());
        assert!(decode_addr(&[4, 0, 0]).unwrap().is_none());
        assert!(decode_addr(&[3]).unwrap().is_none());
        assert!(decode_addr(&[3, 5, b'a']).unwrap().is_none());

        let mut d = vec![3, 11];
        d.extend_from_slice(b"example.com");
        d.extend_from_slice(&[0, 80]);
        let (a, n) = decode_addr(&d).unwrap().unwrap();
        assert_eq!(a, Addr::Domain("example.com".into(), 80));
        assert_eq!(n, d.len());

        assert!(decode_addr(&[9, 0, 0, 0, 0, 0, 0]).is_err());
    }

    #[test]
    fn udp_header_round_trip() {
        for dst in ["8.8.8.8:53", "[2606:4700:4700::1111]:53"] {
            let dst = sa(dst);
            let mut pkt = Vec::new();
            encode_udp_header(&dst, &mut pkt);
            assert!(pkt.len() <= MAX_UDP_HEADER);
            pkt.extend_from_slice(b"payload");
            let (addr, payload) = decode_udp_packet(&pkt).unwrap();
            assert_eq!(addr, Addr::Ip(dst));
            assert_eq!(payload, b"payload");
        }
    }

    #[test]
    fn udp_header_rejects_fragments_and_garbage() {
        assert!(decode_udp_packet(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53]).is_err());
        assert!(decode_udp_packet(&[0, 0]).is_err());
        assert!(decode_udp_packet(&[0, 0, 0, 1, 1, 2]).is_err());
        // empty payload is fine
        let (_, p) = decode_udp_packet(&[0, 0, 0, 1, 1, 2, 3, 4, 0, 53]).unwrap();
        assert!(p.is_empty());
    }

    #[test]
    fn relay_addr_fixup() {
        let proxy = sa("172.20.10.1:1080");
        assert_eq!(fix_relay_addr(sa("0.0.0.0:5555"), proxy), sa("172.20.10.1:5555"));
        assert_eq!(fix_relay_addr(sa("[::]:5555"), proxy), sa("172.20.10.1:5555"));
        assert_eq!(fix_relay_addr(sa("192.168.43.1:40000"), proxy), sa("192.168.43.1:40000"));
    }

    #[tokio::test]
    async fn async_connect_against_scripted_server() {
        let (mut client, mut server) = tokio::io::duplex(256);
        let srv = tokio::spawn(async move {
            let mut g = [0u8; 3];
            server.read_exact(&mut g).await.unwrap();
            assert_eq!(g, [5, 1, 0]);
            server.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(req, [5, 1, 0, 1, 93, 184, 216, 34, 0x01, 0xbb]);
            // reply in two pieces to exercise read_exact paths
            server.write_all(&[5, 0, 0, 1, 0, 0]).await.unwrap();
            server.write_all(&[0, 0, 0, 0]).await.unwrap();
        });
        connect(&mut client, &sa("93.184.216.34:443")).await.unwrap();
        srv.await.unwrap();
    }

    #[tokio::test]
    async fn async_request_reports_failure_code() {
        let (mut client, mut server) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let mut g = [0u8; 3];
            server.read_exact(&mut g).await.unwrap();
            server.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            server.read_exact(&mut req).await.unwrap();
            server.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        });
        let err = connect(&mut client, &sa("1.1.1.1:443")).await.unwrap_err();
        assert!(err.to_string().contains("연결 거부됨"), "{err}");
    }

    #[tokio::test]
    async fn async_udp_associate_unspecified_bnd() {
        let (mut client, mut server) = tokio::io::duplex(256);
        tokio::spawn(async move {
            let mut req = [0u8; 10];
            server.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[5, 3, 0, 1]);
            server.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0x04, 0x38]).await.unwrap();
        });
        let proxy = sa("172.20.10.1:1080");
        let (relay, raw) = udp_associate(&mut client, &sa("172.20.10.2:50000"), proxy)
            .await
            .unwrap();
        assert_eq!(relay, sa("172.20.10.1:1080"));
        assert_eq!(raw, Addr::Ip(sa("0.0.0.0:1080")));
    }
}
