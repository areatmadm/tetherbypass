//! `probe` against the in-repo SOCKS5 server, fully on loopback (no internet).

mod support;

use std::net::SocketAddr;
use std::time::Duration;

use support::RelayStyle;
use tb::probe::{self, ProbeOpts};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, UdpSocket};

/// TCP listener that just accepts (CONNECT target).
async fn tcp_target() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { break };
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(s);
            });
        }
    });
    addr
}

/// Fake DNS server: echoes the query with the QR (response) bit set.
async fn dns_target() -> SocketAddr {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = s.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = [0u8; 1500];
        loop {
            let Ok((n, from)) = s.recv_from(&mut buf).await else { break };
            if n >= 12 {
                buf[2] |= 0x80;
                let _ = s.send_to(&buf[..n], from).await;
            }
        }
    });
    addr
}

fn opts(proxy: SocketAddr, tcp: SocketAddr, dns: SocketAddr) -> ProbeOpts {
    let mut o = ProbeOpts::new(proxy, dns.ip());
    o.connect_target = tcp;
    o.dns = dns;
    o.v6_target = None;
    o.step_timeout = Duration::from_secs(3);
    o.quiet = true;
    o
}

#[tokio::test]
async fn probe_succeeds_for_every_relay_style() {
    let (tcp, dns) = (tcp_target().await, dns_target().await);
    for style in [RelayStyle::PerAssociation, RelayStyle::UnspecifiedBnd, RelayStyle::SharedPort] {
        let server = support::start("127.0.0.1:0".parse().unwrap(), style, false).await.unwrap();
        let report = probe::run(&opts(server.addr, tcp, dns))
            .await
            .unwrap_or_else(|e| panic!("{style:?}: {e:#}"));
        assert_eq!(report.relay.ip(), server.addr.ip(), "{style:?}");
        match style {
            RelayStyle::SharedPort => assert_eq!(report.relay, server.addr),
            RelayStyle::UnspecifiedBnd => assert!(report.relay_raw.starts_with("0.0.0.0:"), "{}", report.relay_raw),
            RelayStyle::PerAssociation => assert_eq!(report.relay_raw, report.relay.to_string()),
        }
        assert_eq!(report.ipv6, None);
        use std::sync::atomic::Ordering::Relaxed;
        assert_eq!(server.counters.connects.load(Relaxed), 1);
        assert_eq!(server.counters.associates.load(Relaxed), 1);
        assert!(server.counters.udp_out.load(Relaxed) >= 1);
        assert!(server.counters.udp_in.load(Relaxed) >= 1);
    }
}

#[tokio::test]
async fn probe_reports_missing_phone_app() {
    // Grab a free port and close it again: nothing listens there.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let dead = l.local_addr().unwrap();
    drop(l);
    let err = probe::run(&opts(dead, tcp_target().await, dns_target().await)).await.unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("폰 앱이 실행 중"), "{text}");
}

#[tokio::test]
async fn probe_rejects_a_non_socks_server() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { break };
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        }
    });
    let err = probe::run(&opts(addr, tcp_target().await, dns_target().await)).await.unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("SOCKS5"), "{text}");
}

#[tokio::test]
async fn probe_reports_refused_connect() {
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::PerAssociation, false)
        .await
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed = l.local_addr().unwrap();
    drop(l);
    let err = probe::run(&opts(server.addr, closed, dns_target().await)).await.unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("연결 거부됨"), "{text}");
}

#[tokio::test]
async fn probe_reports_dead_udp_relay() {
    let server = support::start("127.0.0.1:0".parse().unwrap(), RelayStyle::PerAssociation, false)
        .await
        .unwrap();
    // A UDP socket that never answers.
    let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let mut o = opts(server.addr, tcp_target().await, silent.local_addr().unwrap());
    o.step_timeout = Duration::from_millis(900);
    let err = probe::run(&o).await.unwrap_err();
    let text = format!("{err:#}");
    assert!(text.contains("UDP"), "{text}");
    assert!(text.contains("응답이 없습니다"), "{text}");
}
