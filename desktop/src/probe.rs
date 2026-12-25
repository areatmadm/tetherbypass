//! Pre-flight check of the phone's SOCKS5 proxy. Needs no privileges and
//! changes nothing:
//!   1. TCP connect + SOCKS5 greeting
//!   2. CONNECT to a public IP:443
//!   3. UDP ASSOCIATE + one DNS query/answer round trip through the relay
//!   4. (informational) CONNECT to a public IPv6 address

use std::net::{IpAddr, SocketAddr};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};
use tokio::io::AsyncReadExt;
use tokio::time::timeout;

use crate::netbind::{self, BindTo};
use crate::socks5;

#[derive(Debug, Clone)]
pub struct ProbeOpts {
    pub proxy: SocketAddr,
    /// Target of the CONNECT test.
    pub connect_target: SocketAddr,
    /// DNS server (ip:53) queried through the UDP relay.
    pub dns: SocketAddr,
    /// Optional IPv6 CONNECT target (failure is not fatal).
    pub v6_target: Option<SocketAddr>,
    pub bind: BindTo,
    pub step_timeout: Duration,
    pub quiet: bool,
}

impl ProbeOpts {
    pub fn new(proxy: SocketAddr, dns: IpAddr) -> Self {
        Self {
            proxy,
            connect_target: "1.1.1.1:443".parse().expect("literal"),
            dns: SocketAddr::new(dns, 53),
            v6_target: Some("[2606:4700:4700::1111]:443".parse().expect("literal")),
            bind: BindTo::none(),
            step_timeout: Duration::from_secs(5),
            quiet: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeReport {
    /// Relay address datagrams are sent to (after 0.0.0.0 fix-up).
    pub relay: SocketAddr,
    /// BND.ADDR:BND.PORT exactly as the proxy reported it.
    pub relay_raw: String,
    /// Whether the proxy could reach an IPv6 destination (None = not tested).
    pub ipv6: Option<bool>,
}

/// Build a minimal DNS query (`example.com` A, recursion desired).
pub fn dns_query(id: u16) -> Vec<u8> {
    let mut q = Vec::with_capacity(29);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00]); // flags: RD
    q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QD=1
    for label in ["example", "com"] {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&[0, 1, 0, 1]); // QTYPE=A, QCLASS=IN
    q
}

/// Is `msg` a DNS response to the query with this id?
pub fn is_dns_response(msg: &[u8], id: u16) -> bool {
    msg.len() >= 12 && msg[..2] == id.to_be_bytes() && msg[2] & 0x80 != 0
}

fn fresh_id() -> u16 {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0x5a5a);
    (nanos ^ (nanos >> 16) ^ std::process::id()) as u16
}

struct Printer {
    quiet: bool,
}

impl Printer {
    fn begin(&self, text: &str) {
        if !self.quiet {
            use std::io::Write;
            print!("  {text} ... ");
            let _ = std::io::stdout().flush();
        }
    }
    fn end(&self, text: &str) {
        if !self.quiet {
            println!("{text}");
        }
    }
}

async fn step<T, F>(limit: Duration, what: &str, fut: F) -> Result<T>
where
    F: std::future::Future<Output = Result<T>>,
{
    match timeout(limit, fut).await {
        Ok(r) => r,
        Err(_) => bail!("{what}: {} 초 안에 응답이 없습니다.", limit.as_secs()),
    }
}

/// Run all probe steps. The error message says which step failed and what the
/// most likely cause is.
pub async fn run(o: &ProbeOpts) -> Result<ProbeReport> {
    let p = Printer { quiet: o.quiet };
    let proxy = o.proxy;

    // 1. reachability + greeting
    p.begin(&format!("[1/3] SOCKS5 프록시 {proxy} 접속 및 인사"));
    let t0 = Instant::now();
    let mut s = match timeout(o.step_timeout, netbind::tcp_connect(proxy, &o.bind)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            p.end("실패");
            bail!(
                "프록시 {proxy} 에 연결할 수 없습니다 ({e}).\n\
                 폰 앱이 실행 중이고 프록시가 켜져 있는지, PC 가 폰 핫스팟에 연결되어 있는지 확인하세요."
            );
        }
        Err(_) => {
            p.end("실패");
            bail!(
                "프록시 {proxy} 가 {} 초 안에 응답하지 않습니다.\n\
                 폰 앱이 실행 중인지(화면이 꺼져 중지되지 않았는지), 주소/포트가 맞는지 확인하세요.",
                o.step_timeout.as_secs()
            );
        }
    };
    if let Err(e) = step(o.step_timeout, "SOCKS5 인사", socks5::handshake(&mut s)).await {
        p.end("실패");
        return Err(e.context(format!("{proxy} 는 열려 있지만 SOCKS5 프록시로 동작하지 않습니다")));
    }
    p.end(&format!("OK ({} ms)", t0.elapsed().as_millis()));

    // 2. CONNECT
    p.begin(&format!("[2/3] CONNECT {} (폰을 거친 TCP)", o.connect_target));
    let t0 = Instant::now();
    let target = o.connect_target;
    if let Err(e) = step(o.step_timeout * 2, "CONNECT", async {
        socks5::request(&mut s, socks5::CMD_CONNECT, &target).await.map(|_| ())
    })
    .await
    {
        p.end("실패");
        return Err(e.context(format!(
            "프록시를 통한 TCP 연결({target}) 실패. 폰의 셀룰러 데이터가 연결되어 있는지 확인하세요"
        )));
    }
    p.end(&format!("OK ({} ms)", t0.elapsed().as_millis()));
    drop(s);

    // 3. UDP ASSOCIATE + DNS round trip
    p.begin(&format!("[3/3] UDP ASSOCIATE + DNS 질의 ({})", o.dns));
    let t0 = Instant::now();
    let (relay, relay_raw) = match udp_round_trip(o).await {
        Ok(v) => v,
        Err(e) => {
            p.end("실패");
            return Err(e.context(
                "프록시의 UDP 릴레이(UDP ASSOCIATE) 확인 실패. VPN 과 DNS 는 UDP 가 필요합니다",
            ));
        }
    };
    p.end(&format!("OK ({} ms, 릴레이 {relay})", t0.elapsed().as_millis()));
    if relay_raw != relay.to_string() {
        p.end(&format!("        (프록시가 알려준 주소 {relay_raw} → 프록시 호스트로 대체)"));
    }

    // 4. IPv6 reachability through the proxy (informational)
    let mut ipv6 = None;
    if let Some(v6) = o.v6_target {
        p.begin(&format!("[참고] IPv6 CONNECT {v6}"));
        let ok = step(o.step_timeout, "IPv6 CONNECT", async {
            let mut s = netbind::tcp_connect(proxy, &o.bind).await?;
            socks5::connect(&mut s, &v6).await
        })
        .await
        .is_ok();
        p.end(if ok {
            "OK"
        } else {
            "불가 (IPv6 대상은 터널에서 즉시 거부해 IPv4 로 넘어가게 합니다)"
        });
        ipv6 = Some(ok);
    }

    Ok(ProbeReport { relay, relay_raw, ipv6 })
}

async fn udp_round_trip(o: &ProbeOpts) -> Result<(SocketAddr, String)> {
    let proxy = o.proxy;
    let mut ctrl = step(o.step_timeout, "프록시 접속", async {
        netbind::tcp_connect(proxy, &o.bind).await.context("프록시 접속 실패")
    })
    .await?;
    let udp = netbind::udp_socket(proxy, &o.bind).await.context("UDP 소켓 생성 실패")?;
    let client_udp = SocketAddr::new(ctrl.local_addr()?.ip(), udp.local_addr()?.port());
    let (relay, raw) = step(o.step_timeout, "UDP ASSOCIATE", async {
        socks5::handshake(&mut ctrl).await?;
        socks5::udp_associate(&mut ctrl, &client_udp, proxy).await
    })
    .await?;

    // Same socket discipline as the engine: only datagrams from the relay
    // address are accepted, so a passing probe means the engine will work.
    udp.connect(relay)
        .await
        .with_context(|| format!("UDP 릴레이 {relay} 로 연결 실패"))?;

    let id = fresh_id();
    let mut pkt = Vec::new();
    socks5::encode_udp_header(&o.dns, &mut pkt);
    pkt.extend_from_slice(&dns_query(id));

    let mut buf = vec![0u8; 2048];
    let mut ctrl_buf = [0u8; 16];
    // UDP may lose a datagram: try a few times within the step budget.
    let attempts = 3u32;
    let per_try = o.step_timeout / attempts;
    for _ in 0..attempts {
        udp.send(&pkt)
            .await
            .with_context(|| format!("릴레이 {relay} 로 UDP 전송 실패"))?;
        let deadline = tokio::time::Instant::now() + per_try;
        loop {
            tokio::select! {
                r = udp.recv(&mut buf) => {
                    let n = r.context("릴레이 응답 수신 실패 (릴레이 포트가 닫혀 있을 수 있습니다)")?;
                    let from = relay;
                    match socks5::decode_udp_packet(&buf[..n]) {
                        Ok((_, payload)) if is_dns_response(payload, id) => {
                            log::debug!("DNS 응답 {} 바이트 (보낸 쪽 {from})", payload.len());
                            return Ok((relay, raw.to_string()));
                        }
                        Ok(_) => log::debug!("질의와 무관한 데이터그램 무시 ({from})"),
                        Err(e) => log::debug!("잘못된 릴레이 데이터그램 무시 ({from}): {e}"),
                    }
                }
                r = ctrl.read(&mut ctrl_buf) => {
                    if matches!(r, Ok(0) | Err(_)) {
                        bail!("프록시가 UDP 연결의 제어 연결(TCP)을 끊었습니다.");
                    }
                }
                _ = tokio::time::sleep_until(deadline) => break,
            }
        }
    }
    bail!(
        "릴레이 {relay} 로 보낸 DNS 질의({})에 {} 초 동안 응답이 없습니다.",
        o.dns,
        o.step_timeout.as_secs()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_query_layout() {
        let q = dns_query(0xBEEF);
        assert_eq!(&q[..2], &[0xBE, 0xEF]);
        assert_eq!(q[2] & 0x80, 0, "QR bit must be clear in a query");
        assert_eq!(&q[4..6], &[0, 1]);
        assert_eq!(&q[12..20], b"\x07example");
        assert_eq!(&q[20..25], b"\x03com\0");
        assert_eq!(&q[25..], &[0, 1, 0, 1]);
        assert_eq!(q.len(), 29);
    }

    #[test]
    fn dns_response_matching() {
        let mut resp = dns_query(0x1234);
        assert!(!is_dns_response(&resp, 0x1234), "a query is not a response");
        resp[2] |= 0x80;
        assert!(is_dns_response(&resp, 0x1234));
        assert!(!is_dns_response(&resp, 0x1235));
        assert!(!is_dns_response(&resp[..5], 0x1234));
    }
}
