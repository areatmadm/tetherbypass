//! Decision logic for the "wait for the hotspot" phase (`tb up --wait <iface>`).
//!
//! Pure functions only: the caller observes the network and runs the probe,
//! this module decides what the observations mean so the UI can tell the truth.

use std::net::Ipv4Addr;

use crate::sys::NetInfo;

/// Result of one wait-phase check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaitStatus {
    /// No default route (or no usable one): not connected to anything yet.
    NotConnected,
    /// The default route uses another interface than the one being waited on.
    OtherDefault { iface: String },
    /// Target interface is the default, but the phone address is not in its subnet.
    PhoneOffLink { phone: Ipv4Addr },
    /// The link looks right; the probe has not run yet (caller must run it).
    NeedProbe { phone: Ipv4Addr },
    /// On the target link but the phone's proxy did not pass the probe.
    ProxyFailed { phone: Ipv4Addr, port: u16, error: String },
    /// The link changed while probing; retrying.
    LinkChanged,
    /// Probe passed on a stable link; tunnel setup follows.
    Ready { phone: Ipv4Addr },
}

impl WaitStatus {
    /// Fields written to the state file: a code followed by arguments.
    pub fn reason(&self) -> Vec<String> {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect();
        match self {
            WaitStatus::NotConnected => v(&["not-connected"]),
            WaitStatus::OtherDefault { iface } => v(&["other-default", iface]),
            WaitStatus::PhoneOffLink { phone } => v(&["phone-offlink", &phone.to_string()]),
            WaitStatus::NeedProbe { phone } => v(&["probing", &phone.to_string()]),
            WaitStatus::ProxyFailed { phone, port, error } => {
                v(&["proxy", &phone.to_string(), &port.to_string(), &short(error)])
            }
            WaitStatus::LinkChanged => v(&["changed"]),
            WaitStatus::Ready { .. } => v(&["configuring"]),
        }
    }

    /// Human readable line for `-v` logs.
    pub fn describe(&self) -> String {
        match self {
            WaitStatus::NotConnected => "지정한 장치에 연결된 기본 경로가 없습니다".into(),
            WaitStatus::OtherDefault { iface } => {
                format!("기본 경로가 다른 장치({iface})입니다")
            }
            WaitStatus::PhoneOffLink { phone } => {
                format!("폰 주소 {phone} 가 지정한 장치의 네트워크 안에 없습니다")
            }
            WaitStatus::NeedProbe { phone } => format!("{phone} 프록시 점검 중"),
            WaitStatus::ProxyFailed { phone, port, error } => {
                format!("{phone}:{port} 프록시 점검 실패: {}", short(error))
            }
            WaitStatus::LinkChanged => "점검 중 네트워크가 바뀌었습니다".into(),
            WaitStatus::Ready { phone } => format!("{phone} 프록시 점검 통과"),
        }
    }
}

/// First line of an error, single-spaced and bounded (it goes to a tab
/// separated state file read by the menu bar app).
fn short(s: &str) -> String {
    let line = s.lines().next().unwrap_or("");
    let line: String = line.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    line.chars().take(120).collect()
}

/// Same link? `service` (from `networksetup`) is ignored on purpose: it comes
/// from a separate command whose failure yields `None`, so it can differ
/// between two reads of an unchanged link.
pub fn same_link(a: &NetInfo, b: &NetInfo) -> bool {
    a.gateway == b.gateway
        && a.iface == b.iface
        && a.ifindex == b.ifindex
        && a.addr == b.addr
        && a.prefix == b.prefix
}

/// Decide the wait-phase status.
///
/// * `net`: the default-route observation (`None` when detection failed).
/// * `target`: interface passed to `--wait`.
/// * `phone_override`: `--phone`, else the gateway is the phone.
/// * `probe`: `None` = not run yet, else its result (error text on failure).
/// * `recheck`: observation after the probe (`Some(None)` = detection failed);
///   `None` = not re-read yet.
pub fn evaluate(
    net: Option<&NetInfo>,
    target: &str,
    phone_override: Option<Ipv4Addr>,
    port: u16,
    probe: Option<&Result<(), String>>,
    recheck: Option<Option<&NetInfo>>,
) -> WaitStatus {
    let Some(net) = net else { return WaitStatus::NotConnected };
    if net.iface != target {
        return WaitStatus::OtherDefault { iface: net.iface.clone() };
    }
    let phone = phone_override.unwrap_or(net.gateway);
    if net.prefix == 0 || !net.subnet().contains(phone) {
        return WaitStatus::PhoneOffLink { phone };
    }
    let Some(probe) = probe else { return WaitStatus::NeedProbe { phone } };
    if let Err(error) = probe {
        return WaitStatus::ProxyFailed { phone, port, error: error.clone() };
    }
    match recheck {
        Some(Some(again)) if same_link(again, net) => WaitStatus::Ready { phone },
        Some(_) => WaitStatus::LinkChanged,
        None => WaitStatus::Ready { phone },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(iface: &str, gw: [u8; 4], addr: [u8; 4], service: Option<&str>) -> NetInfo {
        NetInfo {
            gateway: Ipv4Addr::from(gw),
            iface: iface.into(),
            ifindex: 11,
            addr: Ipv4Addr::from(addr),
            prefix: 28,
            service: service.map(String::from),
        }
    }

    fn hotspot() -> NetInfo {
        net("en0", [172, 20, 10, 1], [172, 20, 10, 4], Some("Wi-Fi"))
    }

    #[test]
    fn no_default_route_is_not_connected() {
        assert_eq!(evaluate(None, "en0", None, 1080, None, None), WaitStatus::NotConnected);
    }

    #[test]
    fn other_interface_is_default() {
        let n = net("en5", [192, 168, 1, 1], [192, 168, 1, 9], None);
        assert_eq!(
            evaluate(Some(&n), "en0", None, 1080, None, None),
            WaitStatus::OtherDefault { iface: "en5".into() }
        );
    }

    #[test]
    fn already_connected_before_start_goes_straight_to_probe() {
        // The very first observation is already on the hotspot.
        let n = hotspot();
        let phone = Ipv4Addr::new(172, 20, 10, 1);
        assert_eq!(
            evaluate(Some(&n), "en0", None, 1080, None, None),
            WaitStatus::NeedProbe { phone }
        );
        assert_eq!(
            evaluate(Some(&n), "en0", None, 1080, Some(&Ok(())), Some(Some(&n))),
            WaitStatus::Ready { phone }
        );
    }

    #[test]
    fn wrong_port_or_app_stopped_reports_proxy() {
        let n = hotspot();
        let st = evaluate(Some(&n), "en0", None, 1080, Some(&Err("refused\nmore".into())), None);
        assert_eq!(
            st,
            WaitStatus::ProxyFailed {
                phone: Ipv4Addr::new(172, 20, 10, 1),
                port: 1080,
                error: "refused\nmore".into()
            }
        );
        // Only the first line is carried to the UI.
        assert_eq!(st.reason(), vec!["proxy", "172.20.10.1", "1080", "refused"]);
    }

    #[test]
    fn phone_override_outside_subnet() {
        let n = hotspot();
        let st = evaluate(Some(&n), "en0", Some(Ipv4Addr::new(10, 0, 0, 1)), 1080, None, None);
        assert_eq!(st, WaitStatus::PhoneOffLink { phone: Ipv4Addr::new(10, 0, 0, 1) });
    }

    #[test]
    fn zero_prefix_is_never_on_target() {
        let mut n = hotspot();
        n.prefix = 0;
        assert!(matches!(
            evaluate(Some(&n), "en0", None, 1080, None, None),
            WaitStatus::PhoneOffLink { .. }
        ));
    }

    #[test]
    fn detect_flap_in_service_name_does_not_stall() {
        // `service` differing between two reads of the same link must not
        // make the post-probe check fail forever.
        let a = hotspot();
        let mut b = hotspot();
        b.service = None;
        assert_ne!(a, b);
        let phone = Ipv4Addr::new(172, 20, 10, 1);
        assert_eq!(
            evaluate(Some(&a), "en0", None, 1080, Some(&Ok(())), Some(Some(&b))),
            WaitStatus::Ready { phone }
        );
    }

    #[test]
    fn real_change_during_probe_is_reported() {
        let a = hotspot();
        let b = net("en0", [172, 20, 10, 1], [172, 20, 10, 5], Some("Wi-Fi"));
        for again in [Some(&b), None] {
            assert_eq!(
                evaluate(Some(&a), "en0", None, 1080, Some(&Ok(())), Some(again)),
                WaitStatus::LinkChanged
            );
        }
    }

    #[test]
    fn reason_codes_are_stable() {
        assert_eq!(WaitStatus::NotConnected.reason(), vec!["not-connected"]);
        assert_eq!(WaitStatus::LinkChanged.reason(), vec!["changed"]);
        assert_eq!(
            WaitStatus::Ready { phone: Ipv4Addr::LOCALHOST }.reason(),
            vec!["configuring"]
        );
        assert_eq!(
            WaitStatus::OtherDefault { iface: "en5".into() }.reason(),
            vec!["other-default", "en5"]
        );
    }
}
