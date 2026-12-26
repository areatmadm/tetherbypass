//! Overload protection for the connection set-up towards the phone's proxy.
//!
//! One misbehaving client (Tailscale probing dozens of DERP servers over UDP
//! and TCP at once, for example) can start hundreds of SOCKS5 handshakes in a
//! second. Without a bound they all hit the phone together; once the phone
//! starts resetting or refusing, every other flow (DNS, WireGuard) is refused
//! as well. Two small pieces keep that contained:
//!
//! * [`Backoff`]: after a few consecutive "the proxy itself failed" results
//!   all new handshakes pause briefly, growing up to a ceiling, and the pause
//!   ends with the first success.
//! * [`is_proxy_overload`]: decides which errors count as such a failure.
//!   Refusals that describe the *destination* (host unreachable, connection
//!   refused by the target) say the proxy is alive and do not count.

use std::io::ErrorKind;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::socks5::ReplyError;

/// A handshake step against the proxy ran into its time limit.
#[derive(Debug)]
pub struct ProxyTimeout(pub String);

impl std::fmt::Display for ProxyTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for ProxyTimeout {}

/// True when `e` says the proxy (not the destination) is failing: connection
/// reset/refused/closed while talking to it, a time-out, or REP 0x01.
pub fn is_proxy_overload(e: &anyhow::Error) -> bool {
    e.chain().any(|cause| {
        if cause.is::<ProxyTimeout>() {
            return true;
        }
        if let Some(r) = cause.downcast_ref::<ReplyError>() {
            return r.0 == 0x01;
        }
        if let Some(io) = cause.downcast_ref::<std::io::Error>() {
            return matches!(
                io.kind(),
                ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::ConnectionRefused
                    | ErrorKind::UnexpectedEof
                    | ErrorKind::BrokenPipe
                    | ErrorKind::TimedOut
            );
        }
        false
    })
}

/// What a recorded outcome changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transition {
    None,
    /// The failure streak just reached the threshold: new handshakes now pause.
    Engaged(Duration),
    /// A success ended an engaged pause.
    Recovered,
}

#[derive(Debug)]
struct State {
    consecutive: u32,
    until: Option<Instant>,
}

/// Shared pause after consecutive proxy failures. Time is passed in so the
/// behaviour is testable without sleeping.
#[derive(Debug)]
pub struct Backoff {
    threshold: u32,
    base: Duration,
    max: Duration,
    state: Mutex<State>,
}

impl Backoff {
    pub fn new(threshold: u32, base: Duration, max: Duration) -> Self {
        Self { threshold: threshold.max(1), base, max, state: Mutex::new(State { consecutive: 0, until: None }) }
    }

    /// Defaults used by the engine: 3 failures in a row, then 250 ms doubling up to 2 s.
    pub fn standard() -> Self {
        Self::new(3, Duration::from_millis(250), Duration::from_secs(2))
    }

    /// Time left until new handshakes may start again (zero when none).
    pub fn remaining(&self, now: Instant) -> Duration {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.until.map_or(Duration::ZERO, |u| u.saturating_duration_since(now))
    }

    pub fn failure(&self, now: Instant) -> Transition {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        s.consecutive = s.consecutive.saturating_add(1);
        if s.consecutive < self.threshold {
            return Transition::None;
        }
        let shift = (s.consecutive - self.threshold).min(16);
        let pause = self.base.saturating_mul(1u32 << shift).min(self.max);
        let until = now + pause;
        if s.until.is_none_or(|u| u < until) {
            s.until = Some(until);
        }
        if s.consecutive == self.threshold {
            Transition::Engaged(pause)
        } else {
            Transition::None
        }
    }

    pub fn success(&self) -> Transition {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let engaged = s.consecutive >= self.threshold;
        s.consecutive = 0;
        s.until = None;
        if engaged {
            Transition::Recovered
        } else {
            Transition::None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_only_after_threshold_and_grows_to_ceiling() {
        let b = Backoff::new(3, Duration::from_millis(250), Duration::from_secs(2));
        let t0 = Instant::now();
        assert_eq!(b.failure(t0), Transition::None);
        assert_eq!(b.failure(t0), Transition::None);
        assert_eq!(b.remaining(t0), Duration::ZERO);
        assert_eq!(b.failure(t0), Transition::Engaged(Duration::from_millis(250)));
        assert_eq!(b.remaining(t0), Duration::from_millis(250));
        b.failure(t0);
        assert_eq!(b.remaining(t0), Duration::from_millis(500));
        for _ in 0..10 {
            b.failure(t0);
        }
        assert_eq!(b.remaining(t0), Duration::from_secs(2));
        // the pause runs out by itself
        assert_eq!(b.remaining(t0 + Duration::from_secs(3)), Duration::ZERO);
    }

    #[test]
    fn success_resets_the_streak() {
        let b = Backoff::new(2, Duration::from_millis(100), Duration::from_secs(1));
        let t0 = Instant::now();
        b.failure(t0);
        assert_eq!(b.success(), Transition::None, "streak below threshold is not an event");
        b.failure(t0);
        assert_eq!(b.remaining(t0), Duration::ZERO, "streak restarted from zero");
        assert!(matches!(b.failure(t0), Transition::Engaged(_)));
        assert_eq!(b.success(), Transition::Recovered);
        assert_eq!(b.remaining(t0), Duration::ZERO);
    }

    #[test]
    fn classifies_errors() {
        use anyhow::Context;
        let io = |k| anyhow::Error::from(std::io::Error::new(k, "x")).context("SOCKS5 인사 응답을 받지 못했습니다");
        assert!(is_proxy_overload(&io(ErrorKind::ConnectionReset)));
        assert!(is_proxy_overload(&io(ErrorKind::UnexpectedEof)));
        assert!(!is_proxy_overload(&io(ErrorKind::InvalidData)));
        assert!(is_proxy_overload(&anyhow::Error::new(ReplyError(0x01)).context("x")));
        for code in [0x02, 0x03, 0x04, 0x05, 0x07] {
            assert!(!is_proxy_overload(&anyhow::Error::new(ReplyError(code))), "0x{code:02x}");
        }
        assert!(is_proxy_overload(&anyhow::Error::new(ProxyTimeout("t".into()))));
        let r: Result<(), _> = Err(std::io::Error::from(ErrorKind::ConnectionRefused));
        assert!(is_proxy_overload(&r.context("프록시 연결 실패").unwrap_err()));
        assert!(!is_proxy_overload(&anyhow::anyhow!("프록시가 IPv6 대상을 지원하지 않아 거부")));
    }
}
