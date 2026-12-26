//! The packet engine: reads IP packets from the TUN device, terminates TCP and
//! UDP flows in a userspace stack (`ipstack`) and re-originates every flow
//! through the phone's SOCKS5 proxy.
//!
//! * TCP flow  -> one SOCKS5 CONNECT.
//! * UDP flow  -> one SOCKS5 UDP ASSOCIATE (TCP control connection + UDP
//!   socket). The association lives as long as the flow is active; the control
//!   connection is kept open for exactly that long, as the protocol requires.
//!
//! Everything that is not TCP or UDP (ICMP echo etc.) is dropped: SOCKS5
//! cannot carry it.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result};
use ipstack::{IpStack, IpStackConfig, IpStackStream, IpStackTcpStream, IpStackUdpStream, TcpConfig, TcpOptions};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinSet;
use tokio::time::timeout;

use crate::netbind::{self, BindTo};
use crate::socks5;
use crate::throttle::{is_proxy_overload, Backoff, ProxyTimeout, Transition};

#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// SOCKS5 proxy on the phone.
    pub proxy: SocketAddr,
    /// MTU of the TUN device (must match the interface MTU).
    pub mtu: u16,
    /// Idle time after which a UDP flow (and its association) is closed.
    pub udp_timeout: Duration,
    /// Idle time after which a TCP flow is closed.
    pub tcp_idle: Duration,
    /// Pin proxy sockets to the physical interface.
    pub bind: BindTo,
    /// Upper bound on concurrently proxied flows.
    pub max_sessions: usize,
    /// Upper bound on SOCKS5 handshakes in progress at once, separately for
    /// TCP CONNECT and for UDP ASSOCIATE (DNS has its own reserved lane), so a
    /// burst from one client cannot saturate the phone or starve other flows.
    pub max_handshakes: usize,
    /// When false, IPv6 flows are refused immediately instead of being sent to
    /// a proxy that is known not to reach IPv6 destinations.
    pub ipv6: bool,
}

impl EngineConfig {
    pub fn new(proxy: SocketAddr) -> Self {
        Self {
            proxy,
            mtu: 1500,
            udp_timeout: Duration::from_secs(300),
            tcp_idle: Duration::from_secs(3600),
            bind: BindTo::none(),
            max_sessions: 4096,
            max_handshakes: 24,
            ipv6: true,
        }
    }
}

/// Counters shown by `tb up -v` and useful in tests.
#[derive(Debug, Default)]
pub struct Stats {
    pub tcp_opened: AtomicU64,
    pub udp_opened: AtomicU64,
    pub tcp_failed: AtomicU64,
    pub udp_failed: AtomicU64,
    pub dropped: AtomicU64,
    /// Flows given up while waiting for a free handshake slot.
    pub queue_dropped: AtomicU64,
    pub bytes_up: AtomicU64,
    pub bytes_down: AtomicU64,
}

impl Stats {
    pub fn summary(&self) -> String {
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        format!(
            "TCP {}건(실패 {}), UDP {}건(실패 {}), 폐기 {}(대기열 초과 {}), 송신 {} B, 수신 {} B",
            g(&self.tcp_opened),
            g(&self.tcp_failed),
            g(&self.udp_opened),
            g(&self.udp_failed),
            g(&self.dropped),
            g(&self.queue_dropped),
            g(&self.bytes_up),
            g(&self.bytes_down)
        )
    }
}

const PROXY_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const SOCKS_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// How long a flow may wait for a free handshake slot before it is dropped.
const ADMISSION_TIMEOUT: Duration = Duration::from_secs(8);
/// Handshake slots reserved for DNS (UDP port 53), independent of the others.
const DNS_HANDSHAKES: usize = 16;
/// IPv6 header (40) + TCP header (20): an MSS that is safe for both families.
const TCP_OVERHEAD: u16 = 60;

/// Run the engine on `device` until the device fails or is closed.
/// Cancel by dropping the returned future: all flow tasks are aborted with it.
pub async fn run<D>(device: D, cfg: EngineConfig, stats: Arc<Stats>) -> Result<()>
where
    D: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut ip_cfg = IpStackConfig::default();
    ip_cfg
        .mtu(cfg.mtu)
        .map_err(|e| anyhow::anyhow!("MTU {} 는 사용할 수 없습니다: {e}", cfg.mtu))?;
    // The tun crate already strips/adds the 4-byte utun header.
    ip_cfg.packet_information(false);
    ip_cfg.udp_timeout(cfg.udp_timeout);
    let mut tcp_cfg = TcpConfig::default();
    tcp_cfg.timeout = cfg.tcp_idle;
    // Without an MSS option in our SYN-ACK the local kernel falls back to a
    // tiny default segment size.
    tcp_cfg.options = Some(vec![TcpOptions::MaximumSegmentSize(cfg.mtu - TCP_OVERHEAD)]);
    ip_cfg.with_tcp_config(tcp_cfg);

    let mut stack = IpStack::new(ip_cfg, device);
    let cfg = Arc::new(cfg);
    let limit = Arc::new(Semaphore::new(cfg.max_sessions));
    let lanes = Arc::new(Lanes::new(cfg.max_handshakes));
    let mut tasks: JoinSet<()> = JoinSet::new();

    loop {
        let stream = tokio::select! {
            s = stack.accept() => s.context("TUN 장치에서 더 이상 패킷을 읽을 수 없습니다")?,
            Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
        };
        match stream {
            IpStackStream::Tcp(tcp) if unproxyable(&tcp.peer_addr()) => {
                stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
            IpStackStream::Udp(udp) if unproxyable(&udp.peer_addr()) => {
                // e.g. mDNS / SSDP multicast that strayed into the tunnel
                stats.dropped.fetch_add(1, Ordering::Relaxed);
            }
            IpStackStream::Tcp(tcp) => {
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    stats.dropped.fetch_add(1, Ordering::Relaxed);
                    log::warn!("동시 세션 한도({}) 초과: TCP {} 폐기", cfg.max_sessions, tcp.peer_addr());
                    continue;
                };
                let (cfg, stats, lanes) = (cfg.clone(), stats.clone(), lanes.clone());
                tasks.spawn(async move {
                    let _permit = permit;
                    let (src, dst) = (tcp.local_addr(), tcp.peer_addr());
                    stats.tcp_opened.fetch_add(1, Ordering::Relaxed);
                    match tcp_session(tcp, &cfg, &stats, &lanes).await {
                        Ok(()) => log::debug!("TCP {src} -> {dst} 종료"),
                        Err(e) => {
                            stats.tcp_failed.fetch_add(1, Ordering::Relaxed);
                            log::info!("TCP {src} -> {dst} 실패: {e:#}");
                        }
                    }
                });
            }
            IpStackStream::Udp(udp) => {
                let Ok(permit) = limit.clone().try_acquire_owned() else {
                    stats.dropped.fetch_add(1, Ordering::Relaxed);
                    log::warn!("동시 세션 한도({}) 초과: UDP {} 폐기", cfg.max_sessions, udp.peer_addr());
                    continue;
                };
                let (cfg, stats, lanes) = (cfg.clone(), stats.clone(), lanes.clone());
                tasks.spawn(async move {
                    let _permit = permit;
                    let (src, dst) = (udp.local_addr(), udp.peer_addr());
                    stats.udp_opened.fetch_add(1, Ordering::Relaxed);
                    match udp_session(udp, &cfg, &stats, &lanes).await {
                        Ok(()) => log::debug!("UDP {src} -> {dst} 종료"),
                        Err(e) => {
                            stats.udp_failed.fetch_add(1, Ordering::Relaxed);
                            log::info!("UDP {src} -> {dst} 실패: {e:#}");
                        }
                    }
                });
            }
            IpStackStream::UnknownTransport(pkt) => {
                stats.dropped.fetch_add(1, Ordering::Relaxed);
                log::trace!(
                    "TCP/UDP 가 아닌 패킷 폐기: {} -> {} (IP 프로토콜 {:?})",
                    pkt.src_addr(),
                    pkt.dst_addr(),
                    pkt.ip_protocol()
                );
            }
            IpStackStream::UnknownNetwork(raw) => {
                stats.dropped.fetch_add(1, Ordering::Relaxed);
                log::trace!("해석할 수 없는 패킷 {} 바이트 폐기", raw.len());
            }
        }
    }
}

/// Destinations that can never be reached through a unicast proxy.
fn unproxyable(dst: &SocketAddr) -> bool {
    match dst.ip() {
        std::net::IpAddr::V4(ip) => ip.is_multicast() || ip.is_broadcast() || ip.is_unspecified(),
        std::net::IpAddr::V6(ip) => ip.is_multicast() || ip.is_unspecified(),
    }
}

/// Idle limit of one UDP flow. DNS queries use a fresh source port each time,
/// so keeping their associations for minutes would only exhaust the session
/// limit; everything else (WireGuard, QUIC, games) gets the configured value,
/// which must stay well above WireGuard's 25 s keepalive / 2 min rekey cadence.
pub fn udp_idle_limit(dst: &SocketAddr, default: Duration) -> Duration {
    const DNS_IDLE: Duration = Duration::from_secs(15);
    if dst.port() == 53 {
        default.min(DNS_IDLE)
    } else {
        default
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lane {
    Tcp,
    Udp,
    Dns,
}

/// Handshake admission control shared by all flows (see `EngineConfig::max_handshakes`).
struct Lanes {
    tcp: Semaphore,
    udp: Semaphore,
    dns: Semaphore,
    backoff: Backoff,
    admission_timeout: Duration,
}

impl Lanes {
    fn new(max_handshakes: usize) -> Self {
        let n = max_handshakes.max(1);
        Self {
            tcp: Semaphore::new(n),
            udp: Semaphore::new(n),
            dns: Semaphore::new(DNS_HANDSHAKES),
            backoff: Backoff::standard(),
            admission_timeout: ADMISSION_TIMEOUT,
        }
    }

    /// Wait for a handshake slot, then for any active back-off pause. DNS
    /// neither waits for nor feeds the back-off: it must keep trying, and one
    /// answered query says nothing about a flooded phone.
    async fn admit(&self, lane: Lane, stats: &Stats) -> Result<SemaphorePermit<'_>> {
        let sem = match lane {
            Lane::Tcp => &self.tcp,
            Lane::Udp => &self.udp,
            Lane::Dns => &self.dns,
        };
        let permit = match timeout(self.admission_timeout, sem.acquire()).await {
            Ok(Ok(p)) => p,
            _ => {
                stats.queue_dropped.fetch_add(1, Ordering::Relaxed);
                anyhow::bail!("프록시 접속 대기열이 가득 차 폐기 (동시 핸드셰이크 한도)");
            }
        };
        if lane != Lane::Dns {
            loop {
                let wait = self.backoff.remaining(std::time::Instant::now());
                if wait.is_zero() {
                    break;
                }
                tokio::time::sleep(wait).await;
            }
        }
        Ok(permit)
    }

    /// Feed the outcome of a handshake into the back-off.
    fn note<T>(&self, lane: Lane, res: &Result<T>) {
        if lane == Lane::Dns {
            return;
        }
        let t = match res {
            Err(e) if is_proxy_overload(e) => self.backoff.failure(std::time::Instant::now()),
            // Destination-side refusals prove the proxy answers.
            _ => self.backoff.success(),
        };
        match t {
            Transition::Engaged(p) => log::warn!(
                "폰 프록시가 연속으로 실패해(리셋/거부/시간 초과) 새 연결 시작을 {} ms 늦춥니다. 폰 앱의 로그/연결 통계에서 '한도 도달'을 확인하세요.",
                p.as_millis()
            ),
            Transition::Recovered => log::info!("폰 프록시가 다시 응답해 새 연결 지연을 해제합니다"),
            Transition::None => {}
        }
    }
}

async fn tcp_session(mut local: IpStackTcpStream, cfg: &EngineConfig, stats: &Stats, lanes: &Lanes) -> Result<()> {
    let dst = local.peer_addr();
    if dst.is_ipv6() && !cfg.ipv6 {
        // Dropping the stream resets the connection, so dual-stack clients
        // fall back to IPv4 at once.
        anyhow::bail!("프록시가 IPv6 대상을 지원하지 않아 거부");
    }
    let mut remote = {
        let _slot = lanes.admit(Lane::Tcp, stats).await?;
        let res = async {
            let mut remote = timeout(PROXY_CONNECT_TIMEOUT, netbind::tcp_connect(cfg.proxy, &cfg.bind))
                .await
                .map_err(|_| anyhow::Error::new(ProxyTimeout(format!("프록시 {} 연결 시간 초과", cfg.proxy))))?
                .with_context(|| format!("프록시 {} 연결 실패", cfg.proxy))?;
            timeout(SOCKS_REQUEST_TIMEOUT, socks5::connect(&mut remote, &dst))
                .await
                .map_err(|_| anyhow::Error::new(ProxyTimeout("SOCKS5 CONNECT 응답 시간 초과".into())))??;
            Ok(remote)
        }
        .await;
        lanes.note(Lane::Tcp, &res);
        res?
    };
    log::debug!("TCP {} -> {dst} 연결됨", local.local_addr());

    let res = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
    match res {
        Ok((up, down)) => {
            stats.bytes_up.fetch_add(up, Ordering::Relaxed);
            stats.bytes_down.fetch_add(down, Ordering::Relaxed);
            Ok(())
        }
        // Resets and idle timeouts are how most flows end; not worth a failure.
        Err(e) => {
            log::debug!("TCP -> {dst} 전송 종료: {e}");
            Ok(())
        }
    }
}

async fn udp_session(mut local: IpStackUdpStream, cfg: &EngineConfig, stats: &Stats, lanes: &Lanes) -> Result<()> {
    let dst = local.peer_addr();
    if dst.is_ipv6() && !cfg.ipv6 {
        anyhow::bail!("프록시가 IPv6 대상을 지원하지 않아 폐기");
    }

    // Control connection: the association exists only while it stays open.
    let lane = if dst.port() == 53 { Lane::Dns } else { Lane::Udp };
    let (mut ctrl, udp, relay) = {
        let _slot = lanes.admit(lane, stats).await?;
        let res = async {
            let mut ctrl = timeout(PROXY_CONNECT_TIMEOUT, netbind::tcp_connect(cfg.proxy, &cfg.bind))
                .await
                .map_err(|_| anyhow::Error::new(ProxyTimeout(format!("프록시 {} 연결 시간 초과", cfg.proxy))))?
                .with_context(|| format!("프록시 {} 연결 실패", cfg.proxy))?;
            let udp = netbind::udp_socket(cfg.proxy, &cfg.bind)
                .await
                .context("UDP 소켓 생성 실패")?;
            // Tell the proxy the exact address our datagrams will come from, so a
            // server that shares one UDP port between associations can tell them apart.
            let client_udp = SocketAddr::new(ctrl.local_addr()?.ip(), udp.local_addr()?.port());
            let (relay, _) = timeout(SOCKS_REQUEST_TIMEOUT, async {
                socks5::handshake(&mut ctrl).await?;
                socks5::udp_associate(&mut ctrl, &client_udp, cfg.proxy).await
            })
            .await
            .map_err(|_| anyhow::Error::new(ProxyTimeout("SOCKS5 UDP ASSOCIATE 응답 시간 초과".into())))??;
            Ok((ctrl, udp, relay))
        }
        .await;
        lanes.note(lane, &res);
        res?
    };
    udp.connect(relay)
        .await
        .with_context(|| format!("UDP 릴레이 {relay} 로 연결 실패"))?;
    log::debug!("UDP {} -> {dst} 릴레이 {relay}", local.local_addr());

    // Per-flow idle limit. The stack's own timer (cfg.udp_timeout) also applies;
    // this one only shortens it for short-lived request/response traffic.
    let idle = udp_idle_limit(&dst, cfg.udp_timeout);
    let mut last_activity = tokio::time::Instant::now();
    let max_payload = cfg.mtu as usize;
    let mut from_local = vec![0u8; 65535];
    let mut from_relay = vec![0u8; 65535];
    let mut out = Vec::with_capacity(max_payload + socks5::MAX_UDP_HEADER);
    let mut ctrl_buf = [0u8; 64];

    loop {
        tokio::select! {
            () = tokio::time::sleep_until(last_activity + idle) => break,
            r = local.read(&mut from_local) => {
                last_activity = tokio::time::Instant::now();
                let n = match r {
                    Ok(0) => break,
                    Ok(n) => n,
                    // The stack reports idle flows as TimedOut: normal end.
                    Err(e) if e.kind() == std::io::ErrorKind::TimedOut => break,
                    Err(e) => return Err(e).context("TUN 쪽 UDP 읽기 실패"),
                };
                out.clear();
                socks5::encode_udp_header(&dst, &mut out);
                out.extend_from_slice(&from_local[..n]);
                udp.send(&out).await.context("UDP 릴레이로 전송 실패")?;
                stats.bytes_up.fetch_add(n as u64, Ordering::Relaxed);
            }
            r = udp.recv(&mut from_relay) => {
                let n = r.context("UDP 릴레이에서 수신 실패")?;
                last_activity = tokio::time::Instant::now();
                let (src, payload) = match socks5::decode_udp_packet(&from_relay[..n]) {
                    Ok(v) => v,
                    Err(e) => {
                        log::debug!("UDP 릴레이의 잘못된 데이터그램 무시: {e}");
                        continue;
                    }
                };
                // The local flow is a 5-tuple; a datagram from any other remote
                // cannot be delivered into it.
                match src.as_ip() {
                    Some(a) if a == dst || a.ip().is_unspecified() => {}
                    _ => {
                        log::trace!("UDP {dst} 흐름에 속하지 않는 응답({src}) 폐기");
                        continue;
                    }
                }
                local.write_all(payload).await.context("TUN 쪽 UDP 쓰기 실패")?;
                stats.bytes_down.fetch_add(payload.len() as u64, Ordering::Relaxed);
            }
            r = ctrl.read(&mut ctrl_buf) => {
                match r {
                    // The proxy closed the control connection: association is gone.
                    Ok(0) | Err(_) => break,
                    Ok(_) => continue,
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overload() -> Result<()> {
        Err(anyhow::Error::new(std::io::Error::from(std::io::ErrorKind::ConnectionReset)).context("SOCKS5 인사 응답을 받지 못했습니다"))
    }

    #[tokio::test]
    async fn handshake_slots_are_bounded_and_dns_has_its_own_lane() {
        let stats = Stats::default();
        let mut lanes = Lanes::new(2);
        lanes.admission_timeout = Duration::from_millis(100);
        let a = lanes.admit(Lane::Udp, &stats).await.unwrap();
        let _b = lanes.admit(Lane::Udp, &stats).await.unwrap();
        // the third UDP handshake finds no slot and is dropped after the wait
        assert!(lanes.admit(Lane::Udp, &stats).await.is_err());
        assert_eq!(stats.queue_dropped.load(Ordering::Relaxed), 1);
        // TCP and DNS are not affected by a UDP flood
        let _t = lanes.admit(Lane::Tcp, &stats).await.unwrap();
        let _d = lanes.admit(Lane::Dns, &stats).await.unwrap();
        // a finished handshake frees its slot
        drop(a);
        assert!(lanes.admit(Lane::Udp, &stats).await.is_ok());
    }

    #[tokio::test]
    async fn consecutive_proxy_failures_pause_new_handshakes_but_not_dns() {
        let stats = Stats::default();
        let lanes = Lanes::new(4);
        for _ in 0..2 {
            lanes.note(Lane::Tcp, &overload());
        }
        assert!(lanes.backoff.remaining(std::time::Instant::now()).is_zero());
        lanes.note(Lane::Tcp, &overload());
        assert!(!lanes.backoff.remaining(std::time::Instant::now()).is_zero());
        // DNS neither waits nor resets the streak
        let t = std::time::Instant::now();
        let _p = lanes.admit(Lane::Dns, &stats).await.unwrap();
        assert!(t.elapsed() < Duration::from_millis(100));
        lanes.note(Lane::Dns, &Ok::<(), anyhow::Error>(()));
        assert!(!lanes.backoff.remaining(std::time::Instant::now()).is_zero());
        // a destination-side refusal shows the proxy answers: pause ends
        lanes.note(Lane::Tcp, &Err::<(), _>(anyhow::Error::new(socks5::ReplyError(0x05))));
        assert!(lanes.backoff.remaining(std::time::Instant::now()).is_zero());
    }

    #[test]
    fn udp_idle_limit_shortens_only_dns() {
        let d = Duration::from_secs(300);
        assert_eq!(udp_idle_limit(&"1.1.1.1:53".parse().unwrap(), d), Duration::from_secs(15));
        assert_eq!(udp_idle_limit(&"1.2.3.4:51820".parse().unwrap(), d), d);
        let short = Duration::from_secs(5);
        assert_eq!(udp_idle_limit(&"1.1.1.1:53".parse().unwrap(), short), short);
    }
}
