//! tb: send all of a desktop's traffic through a SOCKS5 proxy running on a
//! tethered phone, using a TUN device as the system default route.

pub mod engine;
pub mod guictl;
pub mod logger;
pub mod netbind;
pub mod probe;
pub mod socks5;
#[cfg(target_os = "macos")]
pub mod stop;
pub mod state;
pub mod sys;
pub mod throttle;
pub mod tunnel;
pub mod waitstate;
