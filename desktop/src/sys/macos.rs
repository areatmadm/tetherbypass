//! macOS: utun addressing, routes (`route`), DNS (`networksetup`) and the pf
//! kill switch (`pfctl`).
//!
//! All parsing and rule generation is in pure functions so it is unit tested
//! without privileges. Nothing here could be run as root during development;
//! see the report for what is unverified.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use anyhow::{anyhow, bail, Context, Result};

use super::{
    valid_cidr, valid_ifname, valid_ip, Cmd, Ipv4Net, Journal, NetInfo, Platform, Runner, UpCtx, TUN_V4_ADDR,
    TUN_V4_PEER, TUN_V6_ADDR, TUN_V6_PEER, TUN_V6_PREFIX,
};
use crate::state::{State, UndoOp};

// Absolute paths: these run as root, do not trust $PATH.
const ROUTE: &str = "/sbin/route";
const IFCONFIG: &str = "/sbin/ifconfig";
const PFCTL: &str = "/sbin/pfctl";
const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const DSCACHEUTIL: &str = "/usr/bin/dscacheutil";
const KILLALL: &str = "/usr/bin/killall";
const SCUTIL: &str = "/usr/sbin/scutil";

/// SCDynamicStore key under which `--primary-service` publishes the TUN.
const SC_SERVICE: &str = "State:/Network/Service/local.tetherbypass.tb";

/// pf anchor holding the kill switch. The stock /etc/pf.conf evaluates
/// `anchor "com.apple/*"`, so a sub-anchor below `com.apple/` takes effect
/// without touching (or reloading) the user's main ruleset.
pub const PF_ANCHOR: &str = "com.apple/tb-killswitch";
const PF_ANCHOR_POINT: &str = "anchor \"com.apple/*\"";

pub const STATE_PATH: &str = "/var/run/tb.state";

const HALF_ROUTES_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const HALF_ROUTES_V6: [&str; 2] = ["::/1", "8000::/1"];

/// scutil script publishing the TUN as the primary IPv4 service (+ its DNS).
fn sc_publish_script(tun: &str, dns: &[IpAddr]) -> String {
    let servers: Vec<String> = dns.iter().map(|d| d.to_string()).collect();
    format!(
        "d.init\n\
         d.add Addresses * {TUN_V4_ADDR}\n\
         d.add DestAddresses * {TUN_V4_PEER}\n\
         d.add SubnetMasks * 255.255.255.255\n\
         d.add InterfaceName {tun}\n\
         d.add Router {TUN_V4_PEER}\n\
         set {SC_SERVICE}/IPv4\n\
         d.init\n\
         d.add ServerAddresses * {}\n\
         set {SC_SERVICE}/DNS\n\
         quit\n",
        servers.join(" ")
    )
}

fn sc_rank_never_script(id: &str) -> String {
    format!("d.init\nd.add PrimaryRank Never\nset State:/Network/Service/{id}\nquit\n")
}

/// Service IDs are UUIDs or hex strings; never let anything else reach scutil.
fn valid_service_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.chars().all(|c| c.is_ascii_hexdigit() || c == '-')
}

/// From `scutil` "list" output, the keys `State:/Network/Service/<id>/IPv4`.
fn parse_sc_service_ids(list: &str) -> Vec<String> {
    list.lines()
        .filter_map(|l| l.split(" = ").nth(1))
        .filter_map(|k| k.trim().strip_prefix("State:/Network/Service/"))
        .filter_map(|k| k.strip_suffix("/IPv4"))
        .filter(|id| valid_service_id(id))
        .map(str::to_string)
        .collect()
}

/// True when `scutil --nc list` shows a VPN that is connecting or connected.
/// Only these need the hotspot service out of the primary candidates; with no
/// VPN the tunnel service must stay usable as the normal primary service.
fn parse_nc_vpn_active(list: &str) -> bool {
    list.lines().any(|l| {
        let l = l.trim_start_matches(['*', ' ', '\t']);
        let active = ["(Connected)", "(Connecting)", "(Reasserting)"].iter().any(|s| l.starts_with(s));
        active && !NC_IGNORED.iter().any(|id| l.contains(id))
    })
}

/// Overlay VPNs that are usually connected all the time and do not replace
/// the default route (so they never bind an outer socket the way a full
/// tunnel does). Counting them would keep PrimaryRank=Never on permanently.
const NC_IGNORED: &[&str] = &["[VPN:io.tailscale.", "[VPN:com.zerotier."];

/// Whether PrimaryRank=Never should be present on the hotspot service.
fn want_rank_never(always: bool, vpn_active: bool) -> bool {
    always || vpn_active
}

/// What `scutil show State:/Network/Service/<id>` says about our PrimaryRank key.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
enum RankKey {
    Never,
    Absent,
    /// Someone else's key; never touched.
    Foreign,
}

fn parse_rank_key(show: &str) -> RankKey {
    if show.contains("PrimaryRank : Never") {
        RankKey::Never
    } else if show.contains("No such key") {
        RankKey::Absent
    } else {
        RankKey::Foreign
    }
}

/// Maintenance bookkeeping that must survive between `maintain` calls
/// (the platform object is recreated for every call).
#[derive(Default)]
struct MaintState {
    service_id: Option<String>,
    /// Last time we saw the key present or wrote it.
    rank_ok_at: Option<std::time::Instant>,
    vpn_active: Option<bool>,
    removed_count: u32,
}

static MAINT: std::sync::Mutex<MaintState> = std::sync::Mutex::new(MaintState {
    service_id: None,
    rank_ok_at: None,
    vpn_active: None,
    removed_count: 0,
});

fn sc_remove_script() -> String {
    format!("remove {SC_SERVICE}/IPv4\nremove {SC_SERVICE}/DNS\nquit\n")
}

pub struct MacOs;

/// Number of rules left in our pf anchor (`None` when it cannot be read).
/// Used by `tb stop` to prove that the kill switch is really gone.
pub fn leftover_pf_rules(r: &Runner) -> Option<usize> {
    let out = r.query(&Cmd::new(PFCTL, &["-a", PF_ANCHOR, "-sr"])).ok()?;
    out.ok.then(|| out.stdout.lines().filter(|l| !l.trim().is_empty()).count())
}

fn can_restore_gateway(link: &str, gateway: Ipv4Addr) -> bool {
    !link.lines().any(|line| line.trim() == "status: inactive")
        && parse_ifconfig_inet(link).is_some_and(|(addr, prefix)| {
            prefix > 0 && Ipv4Net::new(addr, prefix).contains(gateway)
        })
}

// Dynamic network references follow DHCP without reopening internet access.
fn waiting_rules(iface: &str, port: u16) -> String {
    format!("pass out quick on {iface} inet proto udp from any port 68 to any port 67
pass out quick on {iface} inet proto tcp from any to ({iface}:network) port {port}
block return out quick on {iface} inet proto udp from any to any port 53
pass out quick on {iface} inet proto udp from any to ({iface}:network)
block return out quick on {iface} all
")
}

// ---------------------------------------------------------------------------
// Parsers (pure)
// ---------------------------------------------------------------------------

/// Parse `route -n get <dst>` output into (gateway, interface).
/// The gateway is absent for on-link destinations.
pub fn parse_route_get(text: &str) -> (Option<String>, Option<String>) {
    let mut gateway = None;
    let mut iface = None;
    for line in text.lines() {
        let line = line.trim();
        if let Some(v) = line.strip_prefix("gateway:") {
            gateway = Some(v.trim().to_string());
        } else if let Some(v) = line.strip_prefix("interface:") {
            iface = Some(v.trim().to_string());
        }
    }
    (gateway, iface)
}

/// First IPv4 address and prefix length from `ifconfig <iface>` output.
pub fn parse_ifconfig_inet(text: &str) -> Option<(Ipv4Addr, u8)> {
    for line in text.lines() {
        let mut words = line.split_whitespace();
        if words.next() != Some("inet") {
            continue;
        }
        let addr: Ipv4Addr = words.next()?.parse().ok()?;
        let mut prefix = None;
        while let Some(w) = words.next() {
            if w == "netmask" {
                prefix = words.next().and_then(Ipv4Net::prefix_from_mask);
            }
        }
        return Some((addr, prefix?));
    }
    None
}

/// Find the network service that owns `device` in
/// `networksetup -listnetworkserviceorder` output:
/// ```text
/// (4) Wi-Fi
/// (Hardware Port: Wi-Fi, Device: en0)
/// ```
pub fn parse_service_for_device(text: &str, device: &str) -> Option<String> {
    let needle = format!("Device: {device})");
    let mut prev: Option<&str> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("(Hardware Port:") && line.ends_with(&needle) {
            let name_line = prev?;
            // "(4) Wi-Fi" or "(*) Wi-Fi" for a disabled service.
            let close = name_line.find(") ")?;
            if !name_line.starts_with('(') {
                return None;
            }
            return Some(name_line[close + 2..].trim().to_string());
        }
        if !line.is_empty() {
            prev = Some(line);
        }
    }
    None
}

/// `networksetup -getdnsservers <service>` prints one address per line, or a
/// sentence when none are set (= DNS comes from DHCP).
pub fn parse_dns_servers(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|l| l.parse::<IpAddr>().is_ok())
        .map(str::to_string)
        .collect()
}

/// `pfctl -E` prints `Token : 1234567890` (on stderr).
pub fn parse_pf_token(text: &str) -> Option<String> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix("Token") {
            let tok = rest.trim().trim_start_matches(':').trim();
            if !tok.is_empty() && tok.chars().all(|c| c.is_ascii_digit()) {
                return Some(tok.to_string());
            }
        }
    }
    None
}

// ---------------------------------------------------------------------------
// pf rules (pure)
// ---------------------------------------------------------------------------

/// Parameters of the kill switch ruleset.
#[derive(Debug, Clone)]
pub struct PfParams<'a> {
    pub iface: &'a str,
    pub subnet: Ipv4Net,
    pub gateway: Ipv4Addr,
    pub phone: Ipv4Addr,
    pub port: u16,
    pub dns: &'a [IpAddr],
    pub tun: &'a str,
    pub capture_scoped: bool,
}

/// Generate the kill switch ruleset loaded into [`PF_ANCHOR`].
///
/// Only *outbound* packets on the hotspot interface are filtered; every rule
/// is `quick`, so the first match decides. Allowed on the physical interface:
/// the proxy, the hotspot subnet, DHCP, link-local multicast and IPv6
/// neighbour discovery. Everything else would be forwarded by the phone's NAT
/// and is therefore blocked (answered with RST / ICMP unreachable so
/// applications fail fast instead of hanging).
///
/// `--capture-scoped` (EXPERIMENTAL, UNTESTED): instead of blocking that
/// traffic, divert it into the TUN with pf `route-to`. Why this exists: VPN
/// clients built on NetworkExtension bind their outer sockets to the primary
/// physical interface (IP_BOUND_IF), and route-based clients (wg-quick,
/// OpenVPN) add a host route for the VPN server via the original default
/// gateway. Both make the VPN's encrypted outer packets leave directly through
/// en0, ignoring our 0/1 + 128/1 routes. `route-to (utunN peer)` on the
/// outbound path overrides the interface pf was about to send the packet on,
/// so the packet enters the TUN, is picked up by tb and proxied like any other
/// flow. Replies come back out of the TUN addressed to en0's own address,
/// which the kernel accepts because macOS does not check the arrival
/// interface for local delivery. The rules are stateless (`no state`) so each
/// outbound packet is diverted on its own and return traffic needs no pf
/// state on a different interface.
pub fn pf_rules(p: &PfParams) -> String {
    let i = p.iface;
    let mut r = String::new();
    let mut line = |s: String| {
        r.push_str(&s);
        r.push('\n');
    };
    line(format!(
        "# tb kill switch: iface={} subnet={} phone={}:{} tun={} capture_scoped={}",
        i, p.subnet, p.phone, p.port, p.tun, p.capture_scoped
    ));

    // The phone's own tethering DNS proxy listens on the gateway address and
    // would resolve names outside the tunnel. Block it unless the user asked
    // for exactly that resolver, or the proxy itself listens on port 53.
    let gateway_is_dns = p.dns.contains(&IpAddr::V4(p.gateway));
    let proxy_on_53 = p.phone == p.gateway && p.port == 53;
    if !gateway_is_dns && !proxy_on_53 {
        line(format!(
            "block return out quick on {i} inet proto {{ tcp, udp }} from any to {} port 53",
            p.gateway
        ));
    }
    // The SOCKS5 proxy: TCP control/CONNECT port, and UDP relay (any port:
    // Android hands out an ephemeral relay port per association).
    line(format!(
        "pass out quick on {i} inet proto tcp from any to {} port {}",
        p.phone, p.port
    ));
    line(format!("pass out quick on {i} inet proto udp from any to {}", p.phone));
    // DHCP (renewals are unicast to the gateway, discovery is broadcast).
    line(format!(
        "pass out quick on {i} inet proto udp from any port 68 to any port 67"
    ));
    // The hotspot subnet itself stays on-link.
    line(format!("pass out quick on {i} inet from any to {}", p.subnet));
    // Link-local multicast and broadcast never cross the phone's NAT.
    line(format!("pass out quick on {i} inet from any to 224.0.0.0/24"));
    line(format!("pass out quick on {i} inet from any to 255.255.255.255"));
    // IPv6 essentials: neighbour discovery, router solicitation, link-local.
    line(format!(
        "pass out quick on {i} inet6 proto ipv6-icmp from any to any icmp6-type {{ routersol, routeradv, neighbrsol, neighbradv }}"
    ));
    line(format!("pass out quick on {i} inet6 from any to fe80::/10"));
    line(format!("pass out quick on {i} inet6 from any to ff02::/16"));
    // The hotspot's own IPv6 prefix stays on-link too (the phone itself is in
    // it). Without this, capture-scoped diverted those packets into the TUN,
    // where the phone's SOCKS server cannot connect to itself (error 0x01).
    line(format!("pass out quick on {i} inet6 from any to ({i}:network)"));

    if p.capture_scoped {
        line("# EXPERIMENTAL: divert interface-scoped traffic into the TUN instead of blocking it".to_string());
        line(format!(
            "pass out quick on {i} route-to ({} {}) inet from any to any no state",
            p.tun, TUN_V4_PEER
        ));
        line(format!(
            "pass out quick on {i} route-to ({} {}) inet6 from any to any no state",
            p.tun, TUN_V6_PEER
        ));
    } else {
        line(format!("block return out quick on {i} inet all"));
        line(format!("block return out quick on {i} inet6 all"));
    }
    r
}

// ---------------------------------------------------------------------------
// Platform implementation
// ---------------------------------------------------------------------------

fn is_tunnel_iface(name: &str) -> bool {
    ["utun", "ipsec", "ppp", "tun", "tap", "gif"].iter().any(|p| name.starts_with(p))
}

fn valid_service_name(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.starts_with('-') && !s.chars().any(|c| c.is_control())
}

impl MacOs {
    /// SCDynamicStore service whose IPv4 entity is on `iface` (e.g. en0).
    fn service_id_for(&self, r: &Runner, iface: &str) -> Result<Option<String>> {
        let list = r.query(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin("list State:/Network/Service/[^/]+/IPv4\nquit\n"))?;
        for id in parse_sc_service_ids(&list.stdout) {
            let show = r.query(
                &Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(format!("show State:/Network/Service/{id}/IPv4\nquit\n")),
            )?;
            let on_iface = show
                .stdout
                .lines()
                .any(|l| l.trim().strip_prefix("InterfaceName : ").map(str::trim) == Some(iface));
            if on_iface {
                return Ok(Some(id));
            }
        }
        Ok(None)
    }

    /// Is a NetworkExtension/system VPN connecting or connected?
    fn vpn_active(&self, r: &Runner) -> Result<bool> {
        let out = r.query(&Cmd::new(SCUTIL, &["--nc", "list"]))?;
        Ok(parse_nc_vpn_active(&out.stdout))
    }

    fn route_iface(&self, r: &Runner, dst: &str) -> Result<Option<String>> {
        let out = r.query(&Cmd::new(ROUTE, &["-n", "get", dst]))?;
        Ok(parse_route_get(&out.stdout).1)
    }

    /// Checks that would otherwise fail halfway through the setup.
    fn preflight(&self, r: &Runner, ctx: &UpCtx) -> Result<()> {
        if ctx.net.service.is_none() {
            bail!(
                "인터페이스 {} 에 해당하는 네트워크 서비스를 찾지 못해 DNS 를 바꿀 수 없습니다.\n\
                 `networksetup -listnetworkserviceorder` 출력을 확인하세요.",
                ctx.net.iface
            );
        }
        // Another tunnel already owning the internet routes means a VPN is up.
        if let Some(via) = self.route_iface(r, "1.1.1.1")? {
            if via != ctx.net.iface && via != ctx.tun {
                bail!(
                    "인터넷 경로가 이미 다른 인터페이스({via})를 거칩니다. VPN 이 켜져 있다면 먼저 끄고, \
                     tb up 을 실행한 다음 VPN 을 켜세요."
                );
            }
        }
        if ctx.killswitch {
            if r.dry_run {
                println!("  [dry-run] (확인) {PFCTL} -sr 출력에 `{PF_ANCHOR_POINT}` 가 있는지 검사");
            } else {
                // Our anchor only takes effect if the main ruleset references it.
                let main = r.query(&Cmd::new(PFCTL, &["-sr"]))?;
                if !main.stdout.contains(PF_ANCHOR_POINT) {
                    bail!(
                        "pf 주 규칙에 `{PF_ANCHOR_POINT}` 가 없어 킬 스위치를 걸 수 없습니다.\n\
                         /etc/pf.conf 를 직접 수정해 쓰고 있다면 그 줄을 추가하거나 \
                         `sudo pfctl -f /etc/pf.conf` 로 기본 규칙을 다시 읽은 뒤 재시도하세요.\n\
                         (누출 차단 없이 쓰려면 --no-killswitch)"
                    );
                }
            }
        }
        Ok(())
    }

    fn setup_pf(&self, r: &Runner, ctx: &UpCtx, j: &mut Journal) -> Result<()> {
        let rules = pf_rules(&PfParams {
            iface: &ctx.net.iface,
            subnet: ctx.net.subnet(),
            gateway: ctx.net.gateway,
            phone: ctx.phone,
            port: ctx.port,
            dns: &ctx.dns,
            tun: &ctx.tun,
            capture_scoped: ctx.capture_scoped,
        });

        self.install_pf(r, rules, j)
    }

    fn install_pf(&self, r: &Runner, rules: String, j: &mut Journal) -> Result<()> {
        // `pfctl -n` only parses; it works without root, so even a dry run
        // really validates the generated rules.
        let check = r.query(&Cmd::new(PFCTL, &["-n", "-f", "-"]).with_stdin(rules.clone()))?;
        if !check.ok {
            bail!("생성한 pf 규칙에 문법 오류가 있습니다:\n{}", check.stderr.trim());
        }
        if r.dry_run {
            println!("  [검사] pf 규칙 문법 확인 통과 (pfctl -n)");
        }

        // Replace the waiting rules atomically, keeping the same pf reference.
        if j.state.undo.iter().any(|op| op.kind == "pf-release") {
            r.mutate_ok(&Cmd::new(PFCTL, &["-a", PF_ANCHOR, "-f", "-"]).with_stdin(rules))?;
            return Ok(());
        }
        j.push("pf-flush", &[PF_ANCHOR])?;
        r.mutate_ok(&Cmd::new(PFCTL, &["-a", PF_ANCHOR, "-f", "-"]).with_stdin(rules))?;

        // Enable pf with a reference token so we never disable a pf that some
        // other component (or the user) also relies on.
        let out = r.mutate(&Cmd::new(PFCTL, &["-E"]))?;
        if r.dry_run {
            // The token only exists once pf has really been enabled; record a
            // placeholder so the dry run also shows the matching release.
            println!("  [dry-run] (pfctl -E 가 출력하는 토큰을 상태 파일에 기록; 아래 복구 명령의 `-X 0` 은 실제로는 그 토큰)");
            j.push("pf-release", &["0"])?;
            return Ok(());
        }
        let text = format!("{}\n{}", out.stderr, out.stdout);
        match parse_pf_token(&text) {
            Some(token) => j.push("pf-release", &[&token])?,
            None => bail!("pf 를 켜지 못했습니다 (pfctl -E):\n{}", text.trim()),
        }
        Ok(())
    }

    fn setup_dns(&self, r: &Runner, ctx: &UpCtx, j: &mut Journal) -> Result<()> {
        let Some(service) = ctx.net.service.as_deref() else {
            bail!(
                "인터페이스 {} 에 해당하는 네트워크 서비스를 찾지 못해 DNS 를 바꿀 수 없습니다.\n\
                 `networksetup -listnetworkserviceorder` 출력을 확인하세요.",
                ctx.net.iface
            );
        };
        let current = r.query_ok(&Cmd::new(NETWORKSETUP, &["-getdnsservers", service]))?;
        let previous = parse_dns_servers(&current);

        // Undo runs newest-first: restore the servers, then flush the cache.
        j.push("dns-flush", &[])?;
        let mut undo_args: Vec<&str> = vec![service];
        undo_args.extend(previous.iter().map(String::as_str));
        j.push("dns-restore", &undo_args)?;

        let mut args: Vec<String> = vec!["-setdnsservers".into(), service.to_string()];
        args.extend(ctx.dns.iter().map(|d| d.to_string()));
        r.mutate_ok(&Cmd::new(NETWORKSETUP, &args))?;
        for cmd in flush_dns_cmds() {
            let _ = r.mutate(&cmd)?;
        }
        Ok(())
    }
}

fn flush_dns_cmds() -> Vec<Cmd> {
    vec![
        Cmd::new(DSCACHEUTIL, &["-flushcache"]),
        Cmd::new(KILLALL, &["-HUP", "mDNSResponder"]),
    ]
}

impl Platform for MacOs {
    fn is_admin(&self) -> bool {
        #[cfg(unix)]
        {
            // SAFETY: geteuid has no preconditions.
            unsafe { libc::geteuid() == 0 }
        }
        #[cfg(not(unix))]
        {
            false
        }
    }

    fn admin_hint(&self) -> &'static str {
        "sudo 를 붙여 다시 실행하세요."
    }

    fn state_path(&self) -> PathBuf {
        PathBuf::from(STATE_PATH)
    }

    fn detect(&self, r: &Runner) -> Result<NetInfo> {
        let out = r.query(&Cmd::new(ROUTE, &["-n", "get", "default"]))?;
        let (gateway, iface) = parse_route_get(&out.stdout);
        let Some(iface) = iface else {
            bail!("기본 경로가 없습니다. 폰 핫스팟(Wi-Fi 또는 USB)에 연결되어 있는지 확인하세요.");
        };
        if is_tunnel_iface(&iface) {
            bail!(
                "현재 기본 경로가 터널 인터페이스({iface})입니다. VPN 이 켜져 있다면 먼저 끄고, \
                 tb up 을 실행한 다음 VPN 을 켜세요."
            );
        }
        let gateway: Ipv4Addr = gateway
            .as_deref()
            .and_then(|g| g.parse().ok())
            .ok_or_else(|| anyhow!("기본 경로({iface})의 게이트웨이 주소를 알 수 없습니다."))?;

        let ifc = r.query_ok(&Cmd::new(IFCONFIG, &[iface.as_str()]))?;
        let (addr, prefix) = parse_ifconfig_inet(&ifc)
            .ok_or_else(|| anyhow!("인터페이스 {iface} 의 IPv4 주소를 찾지 못했습니다."))?;

        let services = r.query(&Cmd::new(NETWORKSETUP, &["-listnetworkserviceorder"]))?;
        let service = parse_service_for_device(&services.stdout, &iface);

        Ok(NetInfo {
            gateway,
            ifindex: crate::netbind::ifindex(&iface),
            iface,
            addr,
            prefix,
            service,
        })
    }

    fn connected(&self, r: &Runner, net: &NetInfo) -> Result<bool> {
        let out = r.query(&Cmd::new(IFCONFIG, &[net.iface.as_str()]))?;
        Ok(out.ok && crate::netbind::ifindex(&net.iface) == net.ifindex
            && !out.stdout.lines().any(|line| line.trim() == "status: inactive")
            && parse_ifconfig_inet(&out.stdout) == Some((net.addr, net.prefix)))
    }

    fn prepare_wait(&self, r: &Runner, iface: &str, port: u16, j: &mut Journal) -> Result<()> {
        if !valid_ifname(iface) || !iface.starts_with("en") || crate::netbind::ifindex(iface) == 0 {
            bail!("대기할 물리 인터페이스를 확인하세요 (예: en0).");
        }
        if !r.dry_run && !r.query_ok(&Cmd::new(PFCTL, &["-sr"]))?.contains(PF_ANCHOR_POINT) {
            bail!("pf 기본 규칙에서 {PF_ANCHOR_POINT} 앵커를 찾지 못했습니다.");
        }
        self.install_pf(r, waiting_rules(iface, port), j)
    }

    fn configure(&self, r: &Runner, ctx: &UpCtx, j: &mut Journal) -> Result<()> {
        let tun = ctx.tun.as_str();
        let iface = ctx.net.iface.as_str();

        println!("• 사전 점검");
        self.preflight(r, ctx)?;

        println!("• TUN 주소 설정 ({tun})");
        r.mutate_ok(&Cmd::new(
            IFCONFIG,
            &[
                tun,
                "inet",
                &TUN_V4_ADDR.to_string(),
                &TUN_V4_PEER.to_string(),
                "netmask",
                "255.255.255.255",
                "up",
            ],
        ))?;
        let v6 = r.mutate(&Cmd::new(
            IFCONFIG,
            &[tun, "inet6", TUN_V6_ADDR, "prefixlen", &TUN_V6_PREFIX.to_string(), "alias"],
        ))?;
        if !v6.ok {
            eprintln!("  경고: TUN 에 IPv6 주소를 붙이지 못했습니다: {}", v6.stderr.trim());
        }

        // Two half-default routes are more specific than `default`, so they win
        // without touching the original default route (which stays intact and
        // keeps working the moment the TUN disappears).
        // With --takeover-default the IPv4 default itself points at the TUN, so
        // the half routes are not needed - and they must not exist: being more
        // specific, they would beat the default route a VPN installs when it
        // connects and keep the VPN's inner traffic out of the VPN (observed on
        // a real hotspot with the WireGuard app).
        if ctx.takeover_default {
            println!("• 기본 경로를 터널로 (IPv6 반쪽 경로; IPv4 는 아래 default 교체로 처리)");
        } else {
            println!("• 기본 경로를 터널로 (IPv4/IPv6, 원래 default 는 그대로 둠)");
        }
        for dest in HALF_ROUTES_V4.iter().filter(|_| !ctx.takeover_default) {
            j.push("route-del", &["inet", dest, tun])?;
            r.mutate_ok(&Cmd::new(ROUTE, &["-n", "add", "-inet", dest, "-interface", tun]))?;
        }
        for dest in HALF_ROUTES_V6 {
            j.push("route-del", &["inet6", dest, tun])?;
            let out = r.mutate(&Cmd::new(ROUTE, &["-n", "add", "-inet6", dest, "-interface", tun]))?;
            if !out.ok {
                eprintln!("  경고: IPv6 경로 {dest} 추가 실패: {}", out.stderr.trim());
            }
        }

        // The proxy must stay reachable on the physical link. Inside the
        // hotspot subnet the connected route (more specific than /1) already
        // guarantees that; only a phone address outside it needs a host route.
        if !ctx.net.subnet().contains(ctx.phone) && !ctx.phone.is_loopback() {
            println!("• 프록시 {} 는 핫스팟 서브넷 밖 → 호스트 경로 추가", ctx.phone);
            let phone = ctx.phone.to_string();
            j.push("hostroute-del", &[&phone])?;
            r.mutate_ok(&Cmd::new(
                ROUTE,
                &["-n", "add", "-inet", "-host", &phone, &ctx.net.gateway.to_string()],
            ))?;
        }

        if ctx.takeover_default {
            // EXPERIMENTAL, UNTESTED. Route-based VPN clients (wg-quick,
            // OpenVPN) look up the *default* route's gateway and pin their
            // server address to it. With the default pointing at the TUN peer
            // they pin it into the tunnel instead of onto the phone's NAT. The
            // original gateway is kept as an interface-scoped default, the
            // same arrangement macOS itself uses when a VPN becomes primary.
            println!("• [실험] default 경로를 터널로 교체 (원래 게이트웨이는 -ifscope 로 보존)");
            let gw = ctx.net.gateway.to_string();
            j.push("default-restore", &[&gw, iface])?;
            r.mutate_ok(&Cmd::new(ROUTE, &["-n", "delete", "-inet", "default"]))?;
            let _ = r.mutate(&Cmd::new(
                ROUTE,
                &["-n", "delete", "-inet", "default", "-ifscope", iface],
            ))?;
            r.mutate_ok(&Cmd::new(
                ROUTE,
                &["-n", "add", "-inet", "default", &TUN_V4_PEER.to_string()],
            ))?;
            r.mutate_ok(&Cmd::new(
                ROUTE,
                &["-n", "add", "-inet", "default", &gw, "-ifscope", iface],
            ))?;
        }

        // `route` does not reliably signal failure through its exit status, so
        // check the result instead of trusting it.
        if r.dry_run {
            println!("  [dry-run] (확인) route -n get 1.1.1.1 → interface: {tun}");
            if !ctx.phone.is_loopback() {
                println!("  [dry-run] (확인) route -n get {} → interface: {iface}", ctx.phone);
            }
        } else {
            let via = self.route_iface(r, "1.1.1.1")?;
            if via.as_deref() != Some(tun) {
                bail!(
                    "경로 설정 확인 실패: 1.1.1.1 이 {tun} 이 아니라 {} 로 나갑니다.",
                    via.unwrap_or_else(|| "?".into())
                );
            }
            let via = self.route_iface(r, &ctx.phone.to_string())?;
            if via.as_deref() != Some(iface) {
                bail!(
                    "경로 설정 확인 실패: 프록시 {} 가 {iface} 가 아니라 {} 로 나갑니다.",
                    ctx.phone,
                    via.unwrap_or_else(|| "?".into())
                );
            }
        }

        if ctx.killswitch {
            if ctx.capture_scoped {
                println!("• 킬 스위치 (pf 앵커 {PF_ANCHOR}) + [실험] 스코프 트래픽 포획(route-to)");
            } else {
                println!("• 킬 스위치 (pf 앵커 {PF_ANCHOR})");
            }
            self.setup_pf(r, ctx, j)?;
        } else {
            println!("• 킬 스위치 사용 안 함 (--no-killswitch): 인터페이스에 묶인 트래픽은 폰 NAT 로 새어 나갈 수 있습니다");
        }

        println!(
            "• 시스템 DNS → {}",
            ctx.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")
        );
        self.setup_dns(r, ctx, j)?;

        if ctx.primary_service {
            // EXPERIMENTAL, verified once on a real iPhone hotspot with the
            // WireGuard app. NetworkExtension VPNs bind their outer socket to
            // the interface of the best *non-VPN* network service and only
            // accept replies on it. With the hotspot service (en0) as that
            // service, pf route-to can push the outer packets into the TUN,
            // but the replies then come back on the TUN and are dropped (seen
            // with tcpdump). So:
            //  1. publish the TUN as a network service (no OverridePrimary, so
            //     a VPN connecting later can still become primary), and
            //  2. mark the hotspot service PrimaryRank=Never, which leaves the
            //     TUN as the only physical-looking candidate.
            // The VPN then binds its outer socket to the TUN and both
            // directions stay on it. Both keys live only in the dynamic store
            // (gone after a reboot) and are removed on exit.
            println!("• [실험] 터널을 네트워크 서비스로 등록 ({SC_SERVICE}), 핫스팟 서비스는 기본 후보에서 제외");
            j.push("sc-remove", &[] as &[&str])?;
            r.mutate_ok(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(sc_publish_script(&ctx.tun, &ctx.dns)))?;
            match self.service_id_for(r, iface)? {
                Some(id) => {
                    let key = format!("State:/Network/Service/{id}");
                    let existing = r.query(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(format!("show {key}\nquit\n")))?;
                    if !existing.stdout.contains("No such key") && !r.dry_run {
                        eprintln!("  경고: {key} 가 이미 있어 PrimaryRank 를 건드리지 않습니다 (VPN 중첩이 안 될 수 있음)");
                    } else {
                        // Journal first: maintain() may add the key later.
                        j.push("sc-rank-remove", &[&id])?;
                        let vpn = self.vpn_active(r)?;
                        if want_rank_never(ctx.primary_always, vpn) {
                            r.mutate_ok(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(sc_rank_never_script(&id)))?;
                        } else {
                            println!("  VPN 이 꺼져 있어 PrimaryRank 는 아직 걸지 않습니다 (VPN 연결 중에만 겁니다; 항상 걸려면 --primary-always)");
                        }
                    }
                }
                None => eprintln!("  경고: {iface} 의 네트워크 서비스 ID 를 찾지 못해 PrimaryRank 를 설정하지 않았습니다"),
            }
        }
        Ok(())
    }

    fn maintain(&self, r: &Runner, ctx: &UpCtx) -> Result<()> {
        if !ctx.primary_service {
            return Ok(());
        }
        // Observed on macOS 27: the PrimaryRank=Never key on the hotspot
        // service disappears while the tunnel runs (who removes it is not
        // known yet). Without it the hotspot service becomes the VPN's
        // underlying interface again, the VPN rebinds its outer socket to it,
        // and the VPN stops working. Put it back whenever it is gone, but only
        // while a VPN is connecting/connected: with no VPN the key must be
        // absent so the tunnel service stays a normal primary candidate (with
        // the key set and no VPN, apps saw no usable network at all).
        let cached = MAINT.lock().map(|m| m.service_id.clone()).unwrap_or(None);
        let id = match cached {
            Some(id) => id,
            None => {
                let Some(id) = self.service_id_for(r, &ctx.net.iface)? else {
                    return Ok(());
                };
                if let Ok(mut m) = MAINT.lock() {
                    m.service_id = Some(id.clone());
                }
                id
            }
        };
        let key = format!("State:/Network/Service/{id}");
        let cur = r.query(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(format!("show {key}\nquit\n")))?;
        let state = parse_rank_key(&cur.stdout);
        if state == RankKey::Foreign {
            // Someone else owns this key now; do not overwrite it.
            return Ok(());
        }
        let vpn = self.vpn_active(r)?;
        let want = want_rank_never(ctx.primary_always, vpn);
        let now = std::time::Instant::now();
        let (prev_vpn, since_ok) = {
            let mut m = MAINT.lock().map_err(|_| anyhow::anyhow!("maintain 상태 잠금 실패"))?;
            let prev = m.vpn_active.replace(vpn);
            let since = m.rank_ok_at.map(|t| now.duration_since(t));
            if state == RankKey::Never {
                m.rank_ok_at = Some(now);
            }
            (prev, since)
        };
        if prev_vpn != Some(vpn) {
            log::info!("VPN 상태: {}", if vpn { "연결 중/연결됨" } else { "꺼짐" });
        }
        match (state, want) {
            (RankKey::Never, true) | (RankKey::Absent, false) => {}
            (RankKey::Never, false) => {
                log::info!("VPN 이 꺼져 PrimaryRank=Never 를 해제합니다 (터널 서비스가 기본 서비스가 됩니다)");
                r.mutate_ok(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(format!("remove {key}\nquit\n")))?;
                if let Ok(mut m) = MAINT.lock() {
                    m.rank_ok_at = None;
                }
            }
            (RankKey::Absent, true) => {
                let n = {
                    let mut m = MAINT.lock().map_err(|_| anyhow::anyhow!("maintain 상태 잠금 실패"))?;
                    m.removed_count += 1;
                    m.rank_ok_at = Some(now);
                    m.removed_count
                };
                match since_ok {
                    Some(d) => log::info!(
                        "핫스팟 서비스의 PrimaryRank=Never 가 사라져 다시 설정합니다 (마지막 확인 {} ms 전, 누적 {n}회)",
                        d.as_millis()
                    ),
                    None => log::info!("핫스팟 서비스에 PrimaryRank=Never 를 설정합니다 (누적 {n}회)"),
                }
                r.mutate_ok(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(sc_rank_never_script(&id)))?;
            }
            (RankKey::Foreign, _) => {}
        }
        // Our own service entry may have been dropped the same way.
        let ours = r.query(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(format!("show {SC_SERVICE}/IPv4\nquit\n")))?;
        if ours.stdout.contains("No such key") {
            log::info!("터널 서비스 등록이 사라져 다시 등록합니다");
            r.mutate_ok(&Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(sc_publish_script(&ctx.tun, &ctx.dns)))?;
        }
        Ok(())
    }

    fn recovery_commands(&self, r: &Runner, op: &UndoOp) -> Result<Vec<Cmd>> {
        let cmds = self.undo_cmds(op)?;
        if op.kind != "default-restore" || r.dry_run {
            return Ok(cmds);
        }
        // A newly selected network or VPN owns its own default route.
        let route = r.query(&Cmd::new(ROUTE, &["-n", "get", "default"]))?;
        let (gateway, device) = parse_route_get(&route.stdout);
        if device.is_some() && gateway.as_deref() != Some(&TUN_V4_PEER.to_string()) {
            return Ok(Vec::new());
        }
        let iface = &op.args[1];
        let link = r.query(&Cmd::new(IFCONFIG, &[iface.as_str()]))?;
        let old_gateway = op.args[0].parse::<Ipv4Addr>()?;
        if !link.ok || !can_restore_gateway(&link.stdout, old_gateway) {
            // The tunnel's own default disappears when the device closes.
            return Ok(Vec::new());
        }
        Ok(cmds)
    }

    fn undo_cmds(&self, op: &UndoOp) -> Result<Vec<Cmd>> {
        let a = &op.args;
        match op.kind.as_str() {
            "route-del" => {
                let [family, dest, tun] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if !(family == "inet" || family == "inet6") || !valid_cidr(dest) || !valid_ifname(tun) {
                    bail!("잘못된 인자");
                }
                Ok(vec![Cmd::new(
                    ROUTE,
                    &["-n", "delete", &format!("-{family}"), dest, "-interface", tun],
                )])
            }
            "hostroute-del" => {
                let [ip] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if ip.parse::<Ipv4Addr>().is_err() {
                    bail!("잘못된 인자");
                }
                Ok(vec![Cmd::new(ROUTE, &["-n", "delete", "-inet", "-host", ip])])
            }
            "default-restore" => {
                let [gw, iface] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if gw.parse::<Ipv4Addr>().is_err() || !valid_ifname(iface) {
                    bail!("잘못된 인자");
                }
                Ok(vec![
                    Cmd::new(ROUTE, &["-n", "delete", "-inet", "default"]),
                    Cmd::new(ROUTE, &["-n", "delete", "-inet", "default", "-ifscope", iface]),
                    Cmd::new(ROUTE, &["-n", "add", "-inet", "default", gw]),
                ])
            }
            "pf-flush" => {
                if a.as_slice() != [PF_ANCHOR.to_string()] {
                    bail!("알 수 없는 pf 앵커");
                }
                Ok(vec![Cmd::new(PFCTL, &["-a", PF_ANCHOR, "-F", "all"])])
            }
            "pf-release" => {
                let [token] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if token.is_empty() || !token.chars().all(|c| c.is_ascii_digit()) {
                    bail!("잘못된 pf 토큰");
                }
                Ok(vec![Cmd::new(PFCTL, &["-X", token])])
            }
            "dns-restore" => {
                let Some((service, servers)) = a.split_first() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if !valid_service_name(service) || !servers.iter().all(|s| valid_ip(s)) {
                    bail!("잘못된 인자");
                }
                let mut args: Vec<String> = vec!["-setdnsservers".into(), service.clone()];
                if servers.is_empty() {
                    // "Empty" = back to the DHCP-supplied resolver.
                    args.push("Empty".into());
                } else {
                    args.extend(servers.iter().cloned());
                }
                Ok(vec![Cmd::new(NETWORKSETUP, &args)])
            }
            "dns-flush" => Ok(flush_dns_cmds()),
            "sc-rank-remove" => {
                let [id] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if !valid_service_id(id) {
                    bail!("잘못된 서비스 ID");
                }
                Ok(vec![Cmd::new(SCUTIL, &[] as &[&str])
                    .with_stdin(format!("remove State:/Network/Service/{id}\nquit\n"))])
            }
            "sc-remove" => {
                if !a.is_empty() {
                    bail!("인자 개수가 맞지 않습니다");
                }
                Ok(vec![Cmd::new(SCUTIL, &[] as &[&str]).with_stdin(sc_remove_script())])
            }
            other => bail!("알 수 없는 복구 항목 종류: {other}"),
        }
    }

    fn stateless_cleanup(&self) -> Vec<Cmd> {
        // Flushing our own anchor is always safe, and it is the one leftover
        // that would keep the network blocked if the state file were lost.
        vec![Cmd::new(PFCTL, &["-a", PF_ANCHOR, "-F", "all"])]
    }

    fn pid_alive(&self, pid: u32) -> bool {
        #[cfg(unix)]
        {
            if pid == 0 || pid > i32::MAX as u32 {
                return false;
            }
            // SAFETY: signal 0 only checks for existence / permission.
            let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
            rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
        }
        #[cfg(not(unix))]
        {
            let _ = pid;
            false
        }
    }

    fn status(&self, r: &Runner, state: Option<&State>) -> Result<()> {
        let via = self.route_iface(r, "1.1.1.1").context("경로 조회 실패")?;
        let via = via.unwrap_or_else(|| "(경로 없음)".into());
        let through_tun = is_tunnel_iface(&via);
        println!(
            "인터넷 경로   : 1.1.1.1 → {via} {}",
            if through_tun { "(터널 경유)" } else { "(터널 아님: 폰 NAT 로 직접)" }
        );
        if let Some(st) = state {
            if !st.tun.is_empty() {
                let exists = r
                    .query(&Cmd::new(IFCONFIG, &[st.tun.as_str()]))
                    .map(|o| o.ok)
                    .unwrap_or(false);
                println!("TUN 장치      : {} ({})", st.tun, if exists { "있음" } else { "없음" });
            }
            if valid_ifname(&st.iface) {
                let services = r.query(&Cmd::new(NETWORKSETUP, &["-listnetworkserviceorder"]))?;
                if let Some(svc) = parse_service_for_device(&services.stdout, &st.iface) {
                    let dns = r.query(&Cmd::new(NETWORKSETUP, &["-getdnsservers", svc.as_str()]))?;
                    let servers = parse_dns_servers(&dns.stdout);
                    println!(
                        "시스템 DNS    : {} ({svc})",
                        if servers.is_empty() { "DHCP 기본값".to_string() } else { servers.join(", ") }
                    );
                }
            }
        }
        if self.is_admin() {
            let rules = r.query(&Cmd::new(PFCTL, &["-a", PF_ANCHOR, "-sr"]))?;
            let n = rules.stdout.lines().filter(|l| !l.trim().is_empty()).count();
            println!("킬 스위치(pf) : 규칙 {n}개 {}", if n > 0 { "(적용 중)" } else { "(없음)" });
        } else {
            println!("킬 스위치(pf) : 확인하려면 sudo 로 실행하세요 (sudo tb status)");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTE_GET_DEFAULT: &str = "   route to: default\ndestination: default\n       mask: default\n    gateway: 172.20.10.1\n  interface: en0\n      flags: <UP,GATEWAY,DONE,STATIC,PRCLONING,GLOBAL>\n recvpipe  sendpipe  ssthresh  rtt,msec    rttvar  hopcount      mtu     expire\n       0         0         0         0         0         0      1500         0 \n";

    #[test]
    fn disconnected_gateway_is_not_restored() {
        let link = "inet 10.0.0.3 netmask 0xffffff00";
        let gateway = Ipv4Addr::new(10, 0, 0, 1);
        assert!(can_restore_gateway(link, gateway));
        assert!(!can_restore_gateway(&format!("{link}\nstatus: inactive"), gateway));
        assert!(!can_restore_gateway(link, Ipv4Addr::new(10, 0, 1, 1)));
        assert!(!can_restore_gateway("", gateway));
    }

    #[test]
    fn waiting_firewall_allows_dhcp_and_local_proxy_before_block() {
        let rules = waiting_rules("en0", 1080);
        assert!(rules.contains("port 68 to any port 67"));
        assert!(rules.contains("to (en0:network) port 1080"));
        assert!(rules.ends_with("block return out quick on en0 all\n"));
    }

    #[test]
    fn route_get_default() {
        let (gw, ifc) = parse_route_get(ROUTE_GET_DEFAULT);
        assert_eq!(gw.as_deref(), Some("172.20.10.1"));
        assert_eq!(ifc.as_deref(), Some("en0"));
    }

    #[test]
    fn route_get_onlink_and_missing() {
        let onlink = "   route to: 172.20.10.1\ndestination: 172.20.10.1\n  interface: en0\n      flags: <UP,HOST,DONE,LLINFO,WASCLONED,IFSCOPE,IFREF>\n";
        assert_eq!(parse_route_get(onlink), (None, Some("en0".into())));
        assert_eq!(parse_route_get("route: writing to routing socket: not in table\n"), (None, None));
    }

    #[test]
    fn ifconfig_inet() {
        let text = "en0: flags=8863<UP,BROADCAST,SMART,RUNNING,SIMPLEX,MULTICAST> mtu 1500\n\toptions=6460<TSO4,TSO6,CHANNEL_IO,PARTIAL_CSUM,ZEROINVERT_CSUM>\n\tether c2:25:ac:b5:73:81\n\tinet6 fe80::1004:3ebe:dee0:398c%en0 prefixlen 64 secured scopeid 0xb \n\tinet 172.20.10.2 netmask 0xfffffff0 broadcast 172.20.10.15\n\tnd6 options=201<PERFORMNUD,DAD>\n\tmedia: autoselect\n\tstatus: active\n";
        assert_eq!(parse_ifconfig_inet(text), Some(("172.20.10.2".parse().unwrap(), 28)));
        assert_eq!(parse_ifconfig_inet("en5: flags=8863<UP> mtu 1500\n\tether aa:bb\n"), None);
    }

    const SERVICES: &str = "An asterisk (*) denotes that a network service is disabled.\n(1) Belkin USB-C LAN\n(Hardware Port: Belkin USB-C LAN, Device: en8)\n\n(2) Wi-Fi\n(Hardware Port: Wi-Fi, Device: en0)\n\n(3) iPhone USB\n(Hardware Port: iPhone USB, Device: en7)\n\n(*) Thunderbolt Bridge\n(Hardware Port: Thunderbolt Bridge, Device: bridge0)\n\n(7) SomeVPN\n(Hardware Port: com.example.vpn, Device: )\n";

    #[test]
    fn service_lookup() {
        assert_eq!(parse_service_for_device(SERVICES, "en0").as_deref(), Some("Wi-Fi"));
        assert_eq!(parse_service_for_device(SERVICES, "en7").as_deref(), Some("iPhone USB"));
        assert_eq!(parse_service_for_device(SERVICES, "en8").as_deref(), Some("Belkin USB-C LAN"));
        assert_eq!(parse_service_for_device(SERVICES, "bridge0").as_deref(), Some("Thunderbolt Bridge"));
        assert_eq!(parse_service_for_device(SERVICES, "en1"), None);
        // "en" must not match "en0"/"en8" by prefix
        assert_eq!(parse_service_for_device(SERVICES, "en"), None);
    }

    #[test]
    fn dns_servers() {
        assert!(parse_dns_servers("There aren't any DNS Servers set on Wi-Fi.\n").is_empty());
        assert_eq!(parse_dns_servers("1.1.1.1\n1.0.0.1\n"), vec!["1.1.1.1", "1.0.0.1"]);
        assert_eq!(parse_dns_servers("2606:4700:4700::1111\n"), vec!["2606:4700:4700::1111"]);
    }

    #[test]
    fn pf_token() {
        let text = "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 12602727395847466583\n";
        assert_eq!(parse_pf_token(text).as_deref(), Some("12602727395847466583"));
        assert_eq!(parse_pf_token("pfctl: /dev/pf: Permission denied\n"), None);
        assert_eq!(parse_pf_token("Token : abc\n"), None);
    }

    fn params<'a>(dns: &'a [IpAddr], capture: bool) -> PfParams<'a> {
        PfParams {
            iface: "en0",
            subnet: Ipv4Net::new("172.20.10.2".parse().unwrap(), 28),
            gateway: "172.20.10.1".parse().unwrap(),
            phone: "172.20.10.1".parse().unwrap(),
            port: 1080,
            dns,
            tun: "utun9",
            capture_scoped: capture,
        }
    }

    #[test]
    fn pf_rules_block_mode() {
        let dns = ["1.1.1.1".parse().unwrap()];
        let rules = pf_rules(&params(&dns, false));
        let lines: Vec<&str> = rules.lines().filter(|l| !l.starts_with('#')).collect();
        // gateway DNS is blocked before anything is passed
        assert_eq!(
            lines[0],
            "block return out quick on en0 inet proto { tcp, udp } from any to 172.20.10.1 port 53"
        );
        assert!(lines.contains(&"pass out quick on en0 inet proto tcp from any to 172.20.10.1 port 1080"));
        assert!(lines.contains(&"pass out quick on en0 inet proto udp from any to 172.20.10.1"));
        assert!(lines.contains(&"pass out quick on en0 inet from any to 172.20.10.0/28"));
        assert!(lines.contains(&"pass out quick on en0 inet proto udp from any port 68 to any port 67"));
        // the catch-all blocks are last, for both families
        assert_eq!(lines[lines.len() - 2], "block return out quick on en0 inet all");
        assert_eq!(lines[lines.len() - 1], "block return out quick on en0 inet6 all");
        assert!(!rules.contains("route-to"));
        // every rule is scoped to the hotspot interface and outbound only
        assert!(lines.iter().all(|l| l.contains(" out quick on en0 ")));
    }

    #[test]
    fn nc_list_vpn_detection() {
        assert!(!parse_nc_vpn_active("Available network connection services in the current set (1)\n* (Disconnected)   ABC VPN (x) \"a\"  [VPN:y]\n"));
        assert!(parse_nc_vpn_active("Available network connection services in the current set (1)\n* (Connected)      ABC VPN (x) \"a\"  [VPN:y]\n"));
        assert!(parse_nc_vpn_active("* (Connecting)     ABC VPN (x) \"a\"\n"));
        assert!(!parse_nc_vpn_active(""));
        // Always-on overlay VPNs must not count as an active full tunnel.
        assert!(!parse_nc_vpn_active("* (Connected)      ABC VPN (io.tailscale.ipn.macsys) \"Tailscale\"   [VPN:io.tailscale.ipn.macsys]\n* (Disconnected)   DEF VPN (com.wireguard.macos) \"x\"   [VPN:com.wireguard.macos]\n"));
        assert!(parse_nc_vpn_active("* (Connected)      ABC VPN (io.tailscale.ipn.macsys) \"Tailscale\"   [VPN:io.tailscale.ipn.macsys]\n* (Connecting)     DEF VPN (com.wireguard.macos) \"x\"   [VPN:com.wireguard.macos]\n"));
    }

    #[test]
    fn rank_key_and_policy() {
        assert_eq!(parse_rank_key("<dictionary> {\n  PrimaryRank : Never\n}\n"), RankKey::Never);
        assert_eq!(parse_rank_key("  No such key\n"), RankKey::Absent);
        assert_eq!(parse_rank_key("<dictionary> {\n  Foo : bar\n}\n"), RankKey::Foreign);
        assert!(!want_rank_never(false, false));
        assert!(want_rank_never(false, true));
        assert!(want_rank_never(true, false));
    }

    #[test]
    fn pf_rules_capture_mode() {
        let dns = ["1.1.1.1".parse().unwrap()];
        let rules = pf_rules(&params(&dns, true));
        assert!(rules.contains("pass out quick on en0 route-to (utun9 198.18.0.2) inet from any to any no state"));
        assert!(rules.contains("pass out quick on en0 route-to (utun9 fd7b:7462::2) inet6 from any to any no state"));
        assert!(!rules.contains("inet all"));
        // the proxy pass rule must come before the diversion
        let pass = rules.find("to 172.20.10.1 port 1080").unwrap();
        let divert = rules.find("route-to").unwrap();
        assert!(pass < divert);
    }

    #[test]
    fn pf_rules_keep_gateway_dns_when_requested() {
        let dns = ["172.20.10.1".parse().unwrap()];
        let rules = pf_rules(&params(&dns, false));
        assert!(!rules.contains("port 53"));
    }

    /// The generated rules must be accepted by the real pf parser. `pfctl -n`
    /// only parses and needs no privileges.
    #[cfg(target_os = "macos")]
    #[test]
    fn pf_rules_parse_with_real_pfctl() {
        let dns = ["1.1.1.1".parse().unwrap()];
        let r = Runner::new(false, false);
        for capture in [false, true] {
            let rules = pf_rules(&params(&dns, capture));
            let out = r.query(&Cmd::new(PFCTL, &["-n", "-f", "-"]).with_stdin(rules)).unwrap();
            assert!(out.ok, "pfctl rejected rules: {}", out.stderr);
        }
        // sanity: the parser really does reject garbage
        let bad = r
            .query(&Cmd::new(PFCTL, &["-n", "-f", "-"]).with_stdin("pass out quick on en0 frobnicate\n"))
            .unwrap();
        assert!(!bad.ok);
    }

    #[test]
    fn undo_commands() {
        let p = MacOs;
        let c = p.undo_cmds(&UndoOp::new("route-del", &["inet", "0.0.0.0/1", "utun9"])).unwrap();
        assert_eq!(c[0].display(), "/sbin/route -n delete -inet 0.0.0.0/1 -interface utun9");
        let c = p.undo_cmds(&UndoOp::new("route-del", &["inet6", "8000::/1", "utun9"])).unwrap();
        assert_eq!(c[0].display(), "/sbin/route -n delete -inet6 8000::/1 -interface utun9");
        let c = p.undo_cmds(&UndoOp::new("sc-remove", &[] as &[&str])).unwrap();
        assert_eq!(c[0].stdin.as_deref(), Some(sc_remove_script().as_str()));
        assert!(p.undo_cmds(&UndoOp::new("sc-remove", &["x"])).is_err());
        let c = p.undo_cmds(&UndoOp::new("sc-rank-remove", &["693407EF-FDAD-47BD-BDA8-81420E26593A"])).unwrap();
        assert_eq!(
            c[0].stdin.as_deref(),
            Some("remove State:/Network/Service/693407EF-FDAD-47BD-BDA8-81420E26593A\nquit\n")
        );
        assert!(p.undo_cmds(&UndoOp::new("sc-rank-remove", &["x\nremove State:"])).is_err());
        let ids = parse_sc_service_ids(
            "  subKey [0] = State:/Network/Service/1c33c1ced02a52e0/IPv4\n  subKey [1] = State:/Network/Service/693407EF-FDAD-47BD-BDA8-81420E26593A/IPv4\n  subKey [2] = State:/Network/Service/local.tetherbypass.tb/IPv4\n",
        );
        assert_eq!(ids, vec!["1c33c1ced02a52e0", "693407EF-FDAD-47BD-BDA8-81420E26593A"]);
        let script = sc_publish_script("utun11", &["1.1.1.1".parse().unwrap()]);
        assert!(!script.contains("OverridePrimary"));
        assert!(script.contains("d.add InterfaceName utun11\n"));
        assert!(script.contains(&format!("set {SC_SERVICE}/IPv4\n")));
        assert!(script.contains("d.add ServerAddresses * 1.1.1.1\n"));
        let c = p.undo_cmds(&UndoOp::new("dns-restore", &["Wi-Fi"])).unwrap();
        assert_eq!(c[0].display(), "/usr/sbin/networksetup -setdnsservers Wi-Fi Empty");
        let c = p.undo_cmds(&UndoOp::new("dns-restore", &["iPhone USB", "8.8.8.8", "8.8.4.4"])).unwrap();
        assert_eq!(c[0].display(), "/usr/sbin/networksetup -setdnsservers 'iPhone USB' 8.8.8.8 8.8.4.4");
        let c = p.undo_cmds(&UndoOp::new("pf-release", &["123456"])).unwrap();
        assert_eq!(c[0].display(), "/sbin/pfctl -X 123456");
        let c = p.undo_cmds(&UndoOp::new("pf-flush", &[PF_ANCHOR])).unwrap();
        assert_eq!(c[0].display(), "/sbin/pfctl -a com.apple/tb-killswitch -F all");
        let c = p.undo_cmds(&UndoOp::new("default-restore", &["172.20.10.1", "en0"])).unwrap();
        assert_eq!(c.len(), 3);
        assert_eq!(c[2].display(), "/sbin/route -n add -inet default 172.20.10.1");
        assert_eq!(p.undo_cmds(&UndoOp::new("dns-flush", &[])).unwrap().len(), 2);
    }

    #[test]
    fn undo_rejects_tampered_arguments() {
        let p = MacOs;
        for op in [
            UndoOp::new("route-del", &["inet", "0.0.0.0/1", "utun9; reboot"]),
            UndoOp::new("route-del", &["exec", "0.0.0.0/1", "utun9"]),
            UndoOp::new("route-del", &["inet", "not-a-cidr", "utun9"]),
            UndoOp::new("route-del", &["inet", "0.0.0.0/1"]),
            UndoOp::new("hostroute-del", &["default"]),
            UndoOp::new("pf-flush", &["com.apple/other"]),
            UndoOp::new("pf-release", &["12; rm -rf /"]),
            UndoOp::new("pf-release", &[""]),
            UndoOp::new("dns-restore", &[]),
            UndoOp::new("dns-restore", &["-setwebproxy"]),
            UndoOp::new("dns-restore", &["Wi-Fi", "not-an-ip"]),
            UndoOp::new("default-restore", &["gw", "en0"]),
            UndoOp::new("run", &["/bin/sh"]),
        ] {
            assert!(p.undo_cmds(&op).is_err(), "should reject {op}");
        }
    }

    #[test]
    fn tunnel_interface_detection() {
        assert!(is_tunnel_iface("utun4"));
        assert!(is_tunnel_iface("ipsec0"));
        assert!(!is_tunnel_iface("en0"));
        assert!(!is_tunnel_iface("bridge100"));
    }
}
