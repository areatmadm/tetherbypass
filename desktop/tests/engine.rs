//! End-to-end test of the packet engine without a real TUN device: hand-made
//! IP packets go into a fake device, travel through ipstack, the engine and the
//! in-repo SOCKS5 server to local echo servers, and the reply packets coming
//! back out of the fake device are checked.

mod support;

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use support::RelayStyle;
use tb::engine::{self, EngineConfig, Stats};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

// ---- fake TUN device: one read/write = one packet --------------------------

struct FakeTun {
    to_stack: UnboundedReceiver<Vec<u8>>,
    from_stack: UnboundedSender<Vec<u8>>,
}

impl AsyncRead for FakeTun {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        match self.to_stack.poll_recv(cx) {
            Poll::Ready(Some(pkt)) => {
                buf.put_slice(&pkt);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())), // EOF
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for FakeTun {
    fn poll_write(self: Pin<&mut Self>, _cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let _ = self.from_stack.send(buf.to_vec());
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

struct Harness {
    inject: UnboundedSender<Vec<u8>>,
    output: UnboundedReceiver<Vec<u8>>,
    stats: Arc<Stats>,
    _engine: tokio::task::JoinHandle<()>,
}

impl Harness {
    fn start(proxy: SocketAddr) -> Self {
        let (inject, to_stack) = unbounded_channel();
        let (from_stack, output) = unbounded_channel();
        let stats = Arc::new(Stats::default());
        let mut cfg = EngineConfig::new(proxy);
        cfg.udp_timeout = Duration::from_secs(5);
        let s = stats.clone();
        let engine = tokio::spawn(async move {
            let _ = engine::run(FakeTun { to_stack, from_stack }, cfg, s).await;
        });
        Harness { inject, output, stats, _engine: engine }
    }

    async fn next_packet(&mut self) -> Vec<u8> {
        tokio::time::timeout(Duration::from_secs(5), self.output.recv())
            .await
            .expect("timed out waiting for a packet from the stack")
            .expect("engine stopped")
    }
}

// ---- packet crafting -------------------------------------------------------

fn csum(chunks: &[&[u8]]) -> u16 {
    let mut sum = 0u32;
    for data in chunks {
        let mut i = 0;
        while i + 1 < data.len() {
            sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn ipv4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, l4: &[u8]) -> Vec<u8> {
    let total = (20 + l4.len()) as u16;
    let mut h = vec![0x45, 0];
    h.extend_from_slice(&total.to_be_bytes());
    h.extend_from_slice(&[0x12, 0x34, 0x40, 0x00, 64, proto, 0, 0]);
    h.extend_from_slice(&src.octets());
    h.extend_from_slice(&dst.octets());
    let c = csum(&[&h]);
    h[10..12].copy_from_slice(&c.to_be_bytes());
    h.extend_from_slice(l4);
    h
}

fn pseudo_v4(proto: u8, src: Ipv4Addr, dst: Ipv4Addr, len: usize) -> Vec<u8> {
    let mut p = Vec::new();
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(&[0, proto]);
    p.extend_from_slice(&(len as u16).to_be_bytes());
    p
}

fn udp4(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut u = Vec::new();
    u.extend_from_slice(&src.1.to_be_bytes());
    u.extend_from_slice(&dst.1.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let c = csum(&[&pseudo_v4(17, src.0, dst.0, len), &u]);
    u[6..8].copy_from_slice(&c.to_be_bytes());
    ipv4(17, src.0, dst.0, &u)
}

fn udp6(src: (Ipv6Addr, u16), dst: (Ipv6Addr, u16), payload: &[u8]) -> Vec<u8> {
    let len = 8 + payload.len();
    let mut u = Vec::new();
    u.extend_from_slice(&src.1.to_be_bytes());
    u.extend_from_slice(&dst.1.to_be_bytes());
    u.extend_from_slice(&(len as u16).to_be_bytes());
    u.extend_from_slice(&[0, 0]);
    u.extend_from_slice(payload);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.0.octets());
    pseudo.extend_from_slice(&dst.0.octets());
    pseudo.extend_from_slice(&(len as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    let c = csum(&[&pseudo, &u]);
    u[6..8].copy_from_slice(&c.to_be_bytes());
    let mut h = vec![0x60, 0, 0, 0];
    h.extend_from_slice(&(len as u16).to_be_bytes());
    h.extend_from_slice(&[17, 64]);
    h.extend_from_slice(&src.0.octets());
    h.extend_from_slice(&dst.0.octets());
    h.extend_from_slice(&u);
    h
}

const SYN: u8 = 0x02;
const ACK: u8 = 0x10;
const PSH: u8 = 0x08;
const FIN: u8 = 0x01;

fn tcp4(src: (Ipv4Addr, u16), dst: (Ipv4Addr, u16), seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut t = Vec::new();
    t.extend_from_slice(&src.1.to_be_bytes());
    t.extend_from_slice(&dst.1.to_be_bytes());
    t.extend_from_slice(&seq.to_be_bytes());
    t.extend_from_slice(&ack.to_be_bytes());
    t.extend_from_slice(&[5 << 4, flags]);
    t.extend_from_slice(&65535u16.to_be_bytes());
    t.extend_from_slice(&[0, 0, 0, 0]);
    t.extend_from_slice(payload);
    let c = csum(&[&pseudo_v4(6, src.0, dst.0, t.len()), &t]);
    t[16..18].copy_from_slice(&c.to_be_bytes());
    ipv4(6, src.0, dst.0, &t)
}

struct Tcp4 {
    src: (Ipv4Addr, u16),
    dst: (Ipv4Addr, u16),
    seq: u32,
    ack: u32,
    flags: u8,
    mss: Option<u16>,
    payload: Vec<u8>,
}

fn parse_tcp4(pkt: &[u8]) -> Option<Tcp4> {
    if pkt.len() < 40 || pkt[0] >> 4 != 4 || pkt[9] != 6 {
        return None;
    }
    let ihl = (pkt[0] & 0x0f) as usize * 4;
    let t = &pkt[ihl..];
    let off = (t[12] >> 4) as usize * 4;
    // look for the MSS option (kind 2, len 4)
    let mut mss = None;
    let mut i = 20;
    while i + 1 < off {
        match t[i] {
            0 => break,
            1 => i += 1,
            2 if t[i + 1] == 4 => {
                mss = Some(u16::from_be_bytes([t[i + 2], t[i + 3]]));
                i += 4;
            }
            _ => i += (t[i + 1] as usize).max(2),
        }
    }
    Some(Tcp4 {
        src: (Ipv4Addr::new(pkt[12], pkt[13], pkt[14], pkt[15]), u16::from_be_bytes([t[0], t[1]])),
        dst: (Ipv4Addr::new(pkt[16], pkt[17], pkt[18], pkt[19]), u16::from_be_bytes([t[2], t[3]])),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        mss,
        payload: t[off..].to_vec(),
    })
}

// ---- local targets ---------------------------------------------------------

async fn udp_echo(bind: &str) -> SocketAddr {
    let s = UdpSocket::bind(bind).await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else { break };
            let mut out = b"echo:".to_vec();
            out.extend_from_slice(&buf[..n]);
            let _ = s.send_to(&out, from).await;
        }
    });
    addr
}

async fn tcp_echo() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            let mut out = b"echo:".to_vec();
                            out.extend_from_slice(&buf[..n]);
                            if s.write_all(&out).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            });
        }
    });
    addr
}

fn v4(a: SocketAddr) -> (Ipv4Addr, u16) {
    match a.ip() {
        IpAddr::V4(ip) => (ip, a.port()),
        IpAddr::V6(_) => panic!("expected IPv4"),
    }
}

const APP: (Ipv4Addr, u16) = (Ipv4Addr::new(198, 18, 0, 1), 40000);

// ---- tests -----------------------------------------------------------------

#[tokio::test]
async fn udp_flow_is_relayed_through_udp_associate() {
    use std::sync::atomic::Ordering::Relaxed;
    for style in [RelayStyle::PerAssociation, RelayStyle::UnspecifiedBnd, RelayStyle::SharedPort] {
        let server = support::start("127.0.0.1:0".parse().unwrap(), style, false).await.unwrap();
        let echo = udp_echo("127.0.0.1:0").await;
        let mut h = Harness::start(server.addr);

        for round in 0..3u8 {
            let msg = format!("hello-{round}");
            h.inject.send(udp4(APP, v4(echo), msg.as_bytes())).unwrap();
            let pkt = h.next_packet().await;
            assert_eq!(pkt[0] >> 4, 4, "{style:?}");
            assert_eq!(pkt[9], 17, "{style:?}: expected UDP");
            // reply is addressed from the remote back to the app
            assert_eq!(&pkt[12..16], &v4(echo).0.octets());
            assert_eq!(&pkt[16..20], &APP.0.octets());
            assert_eq!(u16::from_be_bytes([pkt[20], pkt[21]]), echo.port());
            assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), APP.1);
            assert_eq!(&pkt[28..], format!("echo:{msg}").as_bytes(), "{style:?}");
            // checksums of what the stack emits must verify
            assert_eq!(csum(&[&pkt[..20]]), 0);
            assert_eq!(csum(&[&pseudo_v4(17, v4(echo).0, APP.0, pkt.len() - 20), &pkt[20..]]), 0);
        }
        // one flow = one association, however many datagrams
        assert_eq!(server.counters.associates.load(Relaxed), 1, "{style:?}");
        assert_eq!(server.counters.udp_out.load(Relaxed), 3, "{style:?}");
        assert_eq!(h.stats.udp_opened.load(Relaxed), 1);
        assert_eq!(h.stats.udp_failed.load(Relaxed), 0);
    }
}

#[tokio::test]
async fn two_udp_flows_get_separate_associations() {
    use std::sync::atomic::Ordering::Relaxed;
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::SharedPort, false)
        .await
        .unwrap();
    let echo = udp_echo("127.0.0.1:0").await;
    let mut h = Harness::start(server.addr);
    let app2 = (APP.0, APP.1 + 1);
    h.inject.send(udp4(APP, v4(echo), b"one")).unwrap();
    h.inject.send(udp4(app2, v4(echo), b"two")).unwrap();
    let mut seen = Vec::new();
    for _ in 0..2 {
        let pkt = h.next_packet().await;
        let dport = u16::from_be_bytes([pkt[22], pkt[23]]);
        seen.push((dport, pkt[28..].to_vec()));
    }
    seen.sort();
    // each reply went back to the flow that asked
    assert_eq!(seen, vec![(APP.1, b"echo:one".to_vec()), (app2.1, b"echo:two".to_vec())]);
    assert_eq!(server.counters.associates.load(Relaxed), 2);
}

#[tokio::test]
async fn ipv6_udp_flow_is_relayed() {
    // Skip quietly on hosts without IPv6 loopback.
    let Ok(probe) = UdpSocket::bind("[::1]:0").await else { return };
    drop(probe);
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::SharedPort, false)
        .await
        .unwrap();
    let echo = udp_echo("[::1]:0").await;
    let mut h = Harness::start(server.addr);
    let app: Ipv6Addr = "fd7b:7462::1".parse().unwrap();
    h.inject.send(udp6((app, 41000), (Ipv6Addr::LOCALHOST, echo.port()), b"six")).unwrap();
    let pkt = h.next_packet().await;
    assert_eq!(pkt[0] >> 4, 6);
    assert_eq!(pkt[6], 17);
    assert_eq!(&pkt[8..24], &Ipv6Addr::LOCALHOST.octets());
    assert_eq!(&pkt[24..40], &app.octets());
    assert_eq!(&pkt[48..], b"echo:six");
}

#[tokio::test]
async fn tcp_flow_is_relayed_through_connect() {
    use std::sync::atomic::Ordering::Relaxed;
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::PerAssociation, false)
        .await
        .unwrap();
    let echo = v4(tcp_echo().await);
    let mut h = Harness::start(server.addr);

    // three-way handshake, by hand
    let isn = 1000u32;
    h.inject.send(tcp4(APP, echo, isn, 0, SYN, &[])).unwrap();
    let synack = loop {
        let pkt = h.next_packet().await;
        if let Some(t) = parse_tcp4(&pkt) {
            if t.flags & (SYN | ACK) == (SYN | ACK) {
                break t;
            }
        }
    };
    assert_eq!(synack.src, echo);
    assert_eq!(synack.dst, APP);
    assert_eq!(synack.ack, isn + 1);
    // the engine asks ipstack to advertise an MSS sized for the TUN MTU
    assert_eq!(synack.mss, Some(1500 - 60));
    let mut rcv_next = synack.seq.wrapping_add(1);
    let snd_next = isn + 1;
    h.inject.send(tcp4(APP, echo, snd_next, rcv_next, ACK, &[])).unwrap();

    // send data, collect the echo
    let msg = b"hello through socks";
    h.inject.send(tcp4(APP, echo, snd_next, rcv_next, PSH | ACK, msg)).unwrap();
    let snd_next = snd_next + msg.len() as u32;
    let want = [b"echo:".as_slice(), msg].concat();
    let mut got = Vec::new();
    while got.len() < want.len() {
        let pkt = h.next_packet().await;
        let Some(t) = parse_tcp4(&pkt) else { continue };
        if !t.payload.is_empty() && t.seq == rcv_next {
            rcv_next = rcv_next.wrapping_add(t.payload.len() as u32);
            got.extend_from_slice(&t.payload);
            h.inject.send(tcp4(APP, echo, snd_next, rcv_next, ACK, &[])).unwrap();
        }
    }
    assert_eq!(got, want);
    h.inject.send(tcp4(APP, echo, snd_next, rcv_next, FIN | ACK, &[])).unwrap();

    assert_eq!(server.counters.connects.load(Relaxed), 1);
    assert_eq!(h.stats.tcp_opened.load(Relaxed), 1);
    assert_eq!(h.stats.tcp_failed.load(Relaxed), 0);
}

#[tokio::test]
async fn tcp_to_unreachable_target_is_reset_not_hung() {
    use std::sync::atomic::Ordering::Relaxed;
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::PerAssociation, false)
        .await
        .unwrap();
    // a port with no listener: the proxy answers "connection refused"
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = v4(l.local_addr().unwrap());
    drop(l);
    let h = Harness::start(server.addr);
    h.inject.send(tcp4(APP, closed, 5000, 0, SYN, &[])).unwrap();
    // the flow must be counted as failed promptly
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while h.stats.tcp_failed.load(Relaxed) == 0 {
        assert!(tokio::time::Instant::now() < deadline, "flow was not failed in time");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.counters.connects.load(Relaxed), 1);
}

#[tokio::test]
async fn multicast_never_reaches_the_proxy() {
    use std::sync::atomic::Ordering::Relaxed;
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::PerAssociation, false)
        .await
        .unwrap();
    let h = Harness::start(server.addr);
    // mDNS and limited broadcast
    h.inject.send(udp4(APP, (Ipv4Addr::new(224, 0, 0, 251), 5353), b"mdns")).unwrap();
    h.inject.send(udp4(APP, (Ipv4Addr::BROADCAST, 67), b"dhcp")).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while h.stats.dropped.load(Relaxed) < 2 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(server.counters.associates.load(Relaxed), 0);
    assert_eq!(h.stats.udp_opened.load(Relaxed), 0);
}

#[tokio::test]
async fn ipv6_is_refused_locally_when_proxy_cannot_do_ipv6() {
    use std::sync::atomic::Ordering::Relaxed;
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::SharedPort, false)
        .await
        .unwrap();
    let (inject, to_stack) = unbounded_channel();
    let (from_stack, _output) = unbounded_channel();
    let stats = Arc::new(Stats::default());
    let mut cfg = EngineConfig::new(server.addr);
    cfg.ipv6 = false;
    let s = stats.clone();
    let _engine = tokio::spawn(async move {
        let _ = engine::run(FakeTun { to_stack, from_stack }, cfg, s).await;
    });
    let app: Ipv6Addr = "fd7b:7462::1".parse().unwrap();
    inject.send(udp6((app, 41000), ("2001:db8::1".parse().unwrap(), 53), b"x")).unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while stats.udp_failed.load(Relaxed) == 0 {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // the proxy was never contacted
    assert_eq!(server.counters.associates.load(Relaxed), 0);
}
