//! Sockets that talk to the phone's proxy must leave through the physical
//! hotspot interface no matter what the routing table says (our own TUN owns
//! the default route, and a VPN client started later may add more routes).
//!
//! * macOS: `IP_BOUND_IF` / `IPV6_BOUND_IF` pins the socket to an interface
//!   index (the same mechanism NetworkExtension VPNs use for their own
//!   sockets).
//! * Windows: binding the socket to the physical interface's IPv4 address is
//!   enough, because Windows uses the strong host model for sends (a bound
//!   source address constrains the route lookup to that interface).
//! * elsewhere: nothing; the on-link route to the phone is relied upon.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::net::{TcpSocket, TcpStream, UdpSocket};

/// How to pin proxy-bound sockets to the physical interface.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BindTo {
    /// Interface index for `IP_BOUND_IF` (macOS). 0 / None = do not pin.
    pub ifindex: Option<u32>,
    /// Local IPv4 address to bind to (Windows).
    pub local_v4: Option<Ipv4Addr>,
}

impl BindTo {
    pub fn none() -> Self {
        Self::default()
    }
}

#[cfg(target_os = "macos")]
fn pin_to_interface<S: std::os::fd::AsRawFd>(sock: &S, ifindex: u32, v6: bool) -> io::Result<()> {
    let (level, name) = if v6 {
        (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
    } else {
        (libc::IPPROTO_IP, libc::IP_BOUND_IF)
    };
    let idx: libc::c_uint = ifindex;
    // SAFETY: fd is a valid open socket owned by `sock`; the option value is a
    // properly sized c_uint living on the stack for the duration of the call.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            level,
            name,
            &idx as *const libc::c_uint as *const libc::c_void,
            std::mem::size_of::<libc::c_uint>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Resolve an interface name to its index (0 = not found).
#[cfg(unix)]
pub fn ifindex(name: &str) -> u32 {
    match std::ffi::CString::new(name) {
        // SAFETY: `c` is a valid NUL-terminated string.
        Ok(c) => unsafe { libc::if_nametoindex(c.as_ptr()) },
        Err(_) => 0,
    }
}

#[cfg(not(unix))]
pub fn ifindex(_name: &str) -> u32 {
    0
}

/// Open a TCP connection to `peer`, pinned to the physical interface.
pub async fn tcp_connect(peer: SocketAddr, bind: &BindTo) -> io::Result<TcpStream> {
    let sock = if peer.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    #[cfg(target_os = "macos")]
    if let Some(idx) = bind.ifindex.filter(|i| *i != 0) {
        pin_to_interface(&sock, idx, peer.is_ipv6())?;
    }
    #[cfg(not(target_os = "macos"))]
    if let (Some(local), true) = (bind.local_v4, peer.is_ipv4()) {
        sock.bind(SocketAddr::new(local.into(), 0))?;
    }
    #[cfg(target_os = "macos")]
    let _ = bind.local_v4;
    let stream = sock.connect(peer).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

/// Create an unconnected UDP socket able to reach `peer`'s address family,
/// pinned to the physical interface.
pub async fn udp_socket(peer: SocketAddr, bind: &BindTo) -> io::Result<UdpSocket> {
    let local: SocketAddr = if peer.is_ipv4() {
        #[cfg(not(target_os = "macos"))]
        let ip = bind.local_v4.unwrap_or(Ipv4Addr::UNSPECIFIED);
        #[cfg(target_os = "macos")]
        let ip = Ipv4Addr::UNSPECIFIED;
        SocketAddr::new(ip.into(), 0)
    } else {
        SocketAddr::new(Ipv6Addr::UNSPECIFIED.into(), 0)
    };
    let sock = UdpSocket::bind(local).await?;
    #[cfg(target_os = "macos")]
    if let Some(idx) = bind.ifindex.filter(|i| *i != 0) {
        pin_to_interface(&sock, idx, peer.is_ipv6())?;
    }
    Ok(sock)
}

/// Raise the soft file-descriptor limit; every proxied flow needs one or two
/// sockets and the default soft limit under `sudo` on macOS is only 256.
#[cfg(unix)]
pub fn raise_fd_limit() -> Option<u64> {
    // SAFETY: plain getrlimit/setrlimit calls with a properly initialised struct.
    unsafe {
        let mut lim = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 {
            return None;
        }
        // macOS refuses values above OPEN_MAX (10240) even when the hard limit
        // reads "unlimited".
        let want: libc::rlim_t = 10240;
        let target = if lim.rlim_max < want { lim.rlim_max } else { want };
        if lim.rlim_cur < target {
            lim.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
                return None;
            }
        }
        Some(lim.rlim_cur as u64)
    }
}

#[cfg(not(unix))]
pub fn raise_fd_limit() -> Option<u64> {
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unpinned_tcp_and_udp_work_on_loopback() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        tcp_connect(addr, &BindTo::none()).await.unwrap();
        accept.await.unwrap().unwrap();
        let udp = udp_socket(addr, &BindTo::none()).await.unwrap();
        assert!(udp.local_addr().unwrap().port() != 0);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn pinning_to_loopback_interface_works() {
        let lo = ifindex("lo0");
        assert!(lo != 0);
        assert_eq!(ifindex("definitely-not-an-interface"), 0);
        let bind = BindTo {
            ifindex: Some(lo),
            local_v4: None,
        };
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move { listener.accept().await.map(|_| ()) });
        tcp_connect(addr, &bind).await.unwrap();
        accept.await.unwrap().unwrap();
        udp_socket(addr, &bind).await.unwrap();
    }

    #[test]
    fn fd_limit_can_be_raised() {
        if cfg!(unix) {
            assert!(raise_fd_limit().unwrap_or(0) >= 256);
        }
    }
}
