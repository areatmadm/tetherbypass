//! A tiny SOCKS5 server for tests (tokio only): no-auth, CONNECT and
//! UDP ASSOCIATE. It stands in for the phone app.
//!
//! Shared by the integration tests (`mod support;`) and by
//! `examples/socks5_server.rs` (via `#[path]`), so `tb probe` can be tried
//! against it by hand.

#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

/// How the server reports its UDP relay address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayStyle {
    /// Ephemeral UDP port per association, real address in BND (Android style).
    PerAssociation,
    /// Like `PerAssociation`, but BND.ADDR is 0.0.0.0 (client must substitute
    /// the proxy host).
    UnspecifiedBnd,
    /// One UDP port equal to the TCP port, shared by all associations and
    /// demultiplexed by client ip:port (iOS style).
    SharedPort,
}

#[derive(Debug, Default)]
pub struct Counters {
    pub connects: AtomicU64,
    pub associates: AtomicU64,
    pub udp_out: AtomicU64,
    pub udp_in: AtomicU64,
}

pub struct Server {
    pub addr: SocketAddr,
    pub counters: Arc<Counters>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Server {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Start the server on `bind` (port 0 = any free port).
pub async fn start(bind: SocketAddr, style: RelayStyle, verbose: bool) -> std::io::Result<Server> {
    let listener = TcpListener::bind(bind).await?;
    let addr = listener.local_addr()?;
    let counters = Arc::new(Counters::default());
    let shared = if style == RelayStyle::SharedPort {
        let sock = Arc::new(UdpSocket::bind(addr).await?);
        tokio::spawn(shared_relay(sock.clone(), counters.clone(), verbose));
        Some(sock)
    } else {
        None
    };
    let c = counters.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, peer)) = listener.accept().await else { break };
            let c = c.clone();
            let shared = shared.clone();
            tokio::spawn(async move {
                if let Err(e) = serve(stream, peer, addr, style, shared, c, verbose).await {
                    if verbose {
                        eprintln!("[socks5] {peer}: {e}");
                    }
                }
            });
        }
    });
    Ok(Server { addr, counters, task })
}

fn bad(msg: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, msg.to_string())
}

async fn read_addr(s: &mut TcpStream, atyp: u8) -> std::io::Result<SocketAddr> {
    match atyp {
        1 => {
            let mut b = [0u8; 6];
            s.read_exact(&mut b).await?;
            Ok(SocketAddr::new(
                Ipv4Addr::new(b[0], b[1], b[2], b[3]).into(),
                u16::from_be_bytes([b[4], b[5]]),
            ))
        }
        4 => {
            let mut b = [0u8; 18];
            s.read_exact(&mut b).await?;
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&b[..16]);
            Ok(SocketAddr::new(IpAddr::from(ip), u16::from_be_bytes([b[16], b[17]])))
        }
        _ => Err(bad("unsupported ATYP")),
    }
}

fn reply(code: u8, bnd: SocketAddr) -> Vec<u8> {
    let mut out = vec![5, code, 0];
    push_addr(&mut out, bnd);
    out
}

fn push_addr(out: &mut Vec<u8>, a: SocketAddr) {
    match a.ip() {
        IpAddr::V4(ip) => {
            out.push(1);
            out.extend_from_slice(&ip.octets());
        }
        IpAddr::V6(ip) => {
            out.push(4);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&a.port().to_be_bytes());
}

/// Parse a SOCKS5 UDP datagram: returns (destination, payload offset).
fn parse_udp(buf: &[u8]) -> Option<(SocketAddr, usize)> {
    if buf.len() < 4 || buf[2] != 0 {
        return None;
    }
    match buf[3] {
        1 if buf.len() >= 10 => Some((
            SocketAddr::new(
                Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]).into(),
                u16::from_be_bytes([buf[8], buf[9]]),
            ),
            10,
        )),
        4 if buf.len() >= 22 => {
            let mut ip = [0u8; 16];
            ip.copy_from_slice(&buf[4..20]);
            Some((SocketAddr::new(IpAddr::from(ip), u16::from_be_bytes([buf[20], buf[21]])), 22))
        }
        _ => None,
    }
}

async fn serve(
    mut s: TcpStream,
    peer: SocketAddr,
    listen: SocketAddr,
    style: RelayStyle,
    shared: Option<Arc<UdpSocket>>,
    c: Arc<Counters>,
    verbose: bool,
) -> std::io::Result<()> {
    // greeting
    let mut head = [0u8; 2];
    s.read_exact(&mut head).await?;
    if head[0] != 5 {
        return Err(bad("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods).await?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xff]).await?;
        return Err(bad("no acceptable auth method"));
    }
    s.write_all(&[5, 0]).await?;

    // request
    let mut req = [0u8; 4];
    s.read_exact(&mut req).await?;
    let dst = read_addr(&mut s, req[3]).await?;
    let unspec = SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0);
    match req[1] {
        1 => {
            c.connects.fetch_add(1, Ordering::Relaxed);
            if verbose {
                eprintln!("[socks5] {peer} CONNECT {dst}");
            }
            match TcpStream::connect(dst).await {
                Ok(mut upstream) => {
                    s.write_all(&reply(0, upstream.local_addr().unwrap_or(unspec))).await?;
                    let _ = tokio::io::copy_bidirectional(&mut s, &mut upstream).await;
                }
                Err(_) => s.write_all(&reply(5, unspec)).await?,
            }
            Ok(())
        }
        3 => {
            c.associates.fetch_add(1, Ordering::Relaxed);
            if verbose {
                eprintln!("[socks5] {peer} UDP ASSOCIATE (client says {dst})");
            }
            if let Some(shared) = shared {
                // iOS style: the shared socket does the relaying; this
                // connection only marks the association's lifetime.
                s.write_all(&reply(0, shared.local_addr()?)).await?;
                let mut b = [0u8; 1];
                while matches!(s.read(&mut b).await, Ok(n) if n > 0) {}
                return Ok(());
            }
            let relay = UdpSocket::bind(SocketAddr::new(listen.ip(), 0)).await?;
            let mut bnd = relay.local_addr()?;
            if style == RelayStyle::UnspecifiedBnd {
                bnd.set_ip(Ipv4Addr::UNSPECIFIED.into());
            }
            s.write_all(&reply(0, bnd)).await?;
            relay_until_closed(&mut s, relay, peer.ip(), &c).await
        }
        _ => {
            s.write_all(&reply(7, unspec)).await?;
            Ok(())
        }
    }
}

/// Per-association relay: runs until the TCP control connection closes.
/// `relay` faces the client; separate wildcard-bound sockets face the
/// internet (a socket bound to the listen address, e.g. 127.0.0.1, could not
/// reach public destinations).
async fn relay_until_closed(
    ctrl: &mut TcpStream,
    relay: UdpSocket,
    client_ip: IpAddr,
    c: &Counters,
) -> std::io::Result<()> {
    let out4 = UdpSocket::bind("0.0.0.0:0").await?;
    let out6 = UdpSocket::bind("[::]:0").await.ok();
    let mut client: Option<SocketAddr> = None;
    let mut buf = vec![0u8; 65535];
    let mut rb4 = vec![0u8; 65535];
    let mut rb6 = vec![0u8; 65535];
    let mut cb = [0u8; 1];
    loop {
        let (n, src, reply): (usize, SocketAddr, &[u8]) = tokio::select! {
            r = ctrl.read(&mut cb) => {
                if matches!(r, Ok(0) | Err(_)) {
                    return Ok(());
                }
                continue;
            }
            r = relay.recv_from(&mut buf) => {
                let (n, from) = r?;
                let is_client = match client {
                    Some(cl) => cl == from,
                    None => from.ip() == client_ip,
                };
                if is_client {
                    client = Some(from);
                    if let Some((dst, off)) = parse_udp(&buf[..n]) {
                        c.udp_out.fetch_add(1, Ordering::Relaxed);
                        let _ = match (&out6, dst.is_ipv6()) {
                            (Some(o6), true) => o6.send_to(&buf[off..n], dst).await,
                            _ => out4.send_to(&buf[off..n], dst).await,
                        };
                    }
                }
                continue;
            }
            r = out4.recv_from(&mut rb4) => {
                let (n, from) = r?;
                (n, from, &rb4[..])
            }
            r = async { out6.as_ref().unwrap().recv_from(&mut rb6).await }, if out6.is_some() => {
                let (n, from) = r?;
                (n, from, &rb6[..])
            }
        };
        if let Some(cl) = client {
            c.udp_in.fetch_add(1, Ordering::Relaxed);
            let mut out = vec![0, 0, 0];
            push_addr(&mut out, src);
            out.extend_from_slice(&reply[..n]);
            let _ = relay.send_to(&out, cl).await;
        }
    }
}

/// Shared-port relay: one outbound socket per client ip:port.
async fn shared_relay(sock: Arc<UdpSocket>, c: Arc<Counters>, verbose: bool) {
    use std::collections::HashMap;
    let mut flows: HashMap<SocketAddr, Arc<UdpSocket>> = HashMap::new();
    let mut buf = vec![0u8; 65535];
    loop {
        let Ok((n, from)) = sock.recv_from(&mut buf).await else { return };
        let Some((dst, off)) = parse_udp(&buf[..n]) else { continue };
        let out = match flows.get(&from) {
            Some(o) => o.clone(),
            None => {
                let bind: SocketAddr = if dst.is_ipv4() {
                    "0.0.0.0:0".parse().unwrap()
                } else {
                    "[::]:0".parse().unwrap()
                };
                let Ok(o) = UdpSocket::bind(bind).await else { continue };
                let o = Arc::new(o);
                flows.insert(from, o.clone());
                if verbose {
                    eprintln!("[socks5] new UDP client {from}");
                }
                // replies -> wrap -> back to this client from the shared port
                let (o2, sock2, c2) = (o.clone(), sock.clone(), c.clone());
                tokio::spawn(async move {
                    let mut rb = vec![0u8; 65535];
                    loop {
                        let r = tokio::time::timeout(std::time::Duration::from_secs(120), o2.recv_from(&mut rb)).await;
                        let Ok(Ok((n, src))) = r else { return };
                        c2.udp_in.fetch_add(1, Ordering::Relaxed);
                        let mut out = vec![0, 0, 0];
                        push_addr(&mut out, src);
                        out.extend_from_slice(&rb[..n]);
                        let _ = sock2.send_to(&out, from).await;
                    }
                });
                o
            }
        };
        c.udp_out.fetch_add(1, Ordering::Relaxed);
        let _ = out.send_to(&buf[off..n], dst).await;
    }
}
