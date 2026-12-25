//! Windows: routes and addresses via `netsh`, detection via PowerShell
//! (`Get-NetRoute`), kill switch via Windows Firewall (`netsh advfirewall`).
//!
//! UNVERIFIED: this module has never been run on Windows. It is compiled into
//! test builds on every platform so that its parsing / rule generation is type
//! checked and unit tested, but none of the commands below were executed.
//!
//! Design notes
//! * The wintun adapter (`tb0`) gets its IPv4 address, interface metric and
//!   DNS servers when the `tun` crate creates it. Nothing persistent is
//!   written for those: they disappear with the adapter.
//! * Routes are added with `store=active` (not persisted across reboots).
//! * DNS: Windows asks the resolvers of all interfaces. The TUN adapter gets
//!   the tunnel resolvers and the lowest metric; the phone's own DNS proxy at
//!   the gateway address is blocked by a firewall rule, so nothing is changed
//!   (and nothing needs restoring) on the physical adapter.
//! * Kill switch: Windows Firewall block rules beat allow rules, so "allow the
//!   subnet, block the rest" is expressed as one block rule whose remote
//!   addresses are the complement of the allowed ranges, limited to packets
//!   whose local address is the physical adapter's address. Traffic routed
//!   into the TUN carries the TUN's source address and is not affected.
//!   An interface-scoped IPv6 rule can be removed even after USB unplug.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;

use anyhow::{anyhow, bail, Result};

use super::{
    valid_cidr, Cmd, Journal, NetInfo, Platform, Runner, UpCtx, TUN_V4_PEER, TUN_V6_ADDR, TUN_V6_PEER, TUN_V6_PREFIX,
};
use crate::state::{State, UndoOp};

/// Name of the wintun adapter.
pub const TUN_NAME: &str = "tb0";
/// All firewall rules share one name so one `delete rule` removes them all.
pub const FW_RULE: &str = "tb-killswitch";

const HALF_ROUTES_V4: [&str; 2] = ["0.0.0.0/1", "128.0.0.0/1"];
const HALF_ROUTES_V6: [&str; 2] = ["::/1", "8000::/1"];

pub struct Windows;

fn powershell(script: &str) -> Cmd {
    Cmd::new("powershell", &["-NoProfile", "-NonInteractive", "-Command", script])
}

/// PowerShell that prints `gateway|ifIndex|alias|address|prefix` for the best
/// IPv4 default route that is not our own adapter.
pub fn detect_script() -> String {
    format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         $connected = (Get-NetIPInterface -AddressFamily IPv4 -ConnectionState Connected).InterfaceIndex; \
         $r = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue | \
         Where-Object {{ $connected -contains $_.ifIndex -and $_.NextHop -ne '0.0.0.0' -and $_.InterfaceAlias -ne '{TUN_NAME}' }} | \
         Sort-Object -Property @{{Expression={{ $_.RouteMetric + $_.InterfaceMetric }}}} | Select-Object -First 1; \
         if ($r) {{ $a = Get-NetIPAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4 | Select-Object -First 1; \
         Write-Output ('{{0}}|{{1}}|{{2}}|{{3}}|{{4}}' -f $r.NextHop, $r.ifIndex, $r.InterfaceAlias, $a.IPAddress, $a.PrefixLength) }}"
    )
}

/// Restrict the pre-connection rules to wireless traffic. DHCP broadcasts
/// and private hotspot gateways must remain reachable before we know the IP.
pub fn arm_wifi(r: &Runner, journal: &mut Journal) -> Result<()> {
    let blocked = fw_blocked_ranges(&[
        (Ipv4Addr::new(10, 0, 0, 0), Ipv4Addr::new(10, 255, 255, 255)),
        (Ipv4Addr::new(172, 16, 0, 0), Ipv4Addr::new(172, 31, 255, 255)),
        (Ipv4Addr::new(192, 168, 0, 0), Ipv4Addr::new(192, 168, 255, 255)),
    ]);
    journal.push("fw-del", &[])?;
    for filter in [
        vec![format!("remoteip={blocked},::/1,8000::/1")],
        vec!["protocol=udp".to_string(), "remoteport=53".to_string()],
        vec!["protocol=tcp".to_string(), "remoteport=53".to_string()],
    ] {
        let name = format!("name={FW_RULE}");
        let mut args = vec!["advfirewall", "firewall", "add", "rule", &name,
                            "dir=out", "action=block", "interfacetype=wireless"];
        args.extend(filter.iter().map(String::as_str));
        r.mutate_ok(&Cmd::new("netsh", &args))?;
    }
    Ok(())
}

pub fn wifi_candidates() -> Result<Vec<NetInfo>> {
    // Use .NET's local adapter snapshot instead of the system default route.
    let script = r#"
        [Console]::OutputEncoding = [Text.Encoding]::UTF8
        foreach ($nic in [Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
            if ($nic.NetworkInterfaceType -ne 'Wireless80211' -or $nic.OperationalStatus -ne 'Up') { continue }
            $ip = $nic.GetIPProperties()
            foreach ($gw in $ip.GatewayAddresses) {
                if ($gw.Address.AddressFamily -ne 'InterNetwork') { continue }
                foreach ($a in $ip.UnicastAddresses) {
                    if ($a.Address.AddressFamily -ne 'InterNetwork') { continue }
                    '{0}|{1}|{2}|{3}|{4}' -f $gw.Address,$ip.GetIPv4Properties().Index,$nic.Name,$a.Address,$a.PrefixLength
                }
            }
        }"#;
    let out = Runner::new(false, false).query_ok(&powershell(script))?;
    Ok(out.lines().filter_map(parse_detect)
        .filter(|n| n.gateway.is_private() && n.subnet().contains(n.gateway))
        .collect())
}

/// Parse the single line printed by [`detect_script`].
pub fn parse_detect(text: &str) -> Option<NetInfo> {
    let line = text.lines().map(str::trim).find(|l| l.matches('|').count() == 4)?;
    let f: Vec<&str> = line.split('|').collect();
    Some(NetInfo {
        gateway: f[0].parse().ok()?,
        ifindex: f[1].parse().ok()?,
        iface: f[2].to_string(),
        addr: f[3].parse().ok()?,
        prefix: f[4].parse().ok().filter(|p| *p <= 32)?,
        service: None,
    })
}

/// Complement of the allowed IPv4 ranges within unicast space
/// (1.0.0.0 - 223.255.255.255), in netsh `a-b,c-d` syntax.
pub fn fw_blocked_ranges(allowed: &[(Ipv4Addr, Ipv4Addr)]) -> String {
    const LO: u32 = 0x0100_0000; // 1.0.0.0
    const HI: u32 = 0xDFFF_FFFF; // 223.255.255.255
    let mut ranges: Vec<(u32, u32)> = allowed
        .iter()
        .map(|(a, b)| (u32::from(*a), u32::from(*b)))
        .map(|(a, b)| if a <= b { (a, b) } else { (b, a) })
        .collect();
    ranges.sort_unstable();
    let mut out = Vec::new();
    let mut cursor = LO;
    for (start, end) in ranges {
        if end < cursor {
            continue;
        }
        if start > HI {
            break;
        }
        if start > cursor {
            out.push((cursor, start - 1));
        }
        cursor = match end.checked_add(1) {
            Some(n) => cursor.max(n),
            None => return render_ranges(&out),
        };
        if cursor > HI {
            return render_ranges(&out);
        }
    }
    out.push((cursor, HI));
    render_ranges(&out)
}

fn render_ranges(ranges: &[(u32, u32)]) -> String {
    ranges
        .iter()
        .map(|(a, b)| format!("{}-{}", Ipv4Addr::from(*a), Ipv4Addr::from(*b)))
        .collect::<Vec<_>>()
        .join(",")
}

/// Firewall rules of the kill switch (pure; unit tested).
pub fn fw_rules(net: &NetInfo, phone: Ipv4Addr, dns: &[IpAddr]) -> Vec<Cmd> {
    let subnet = net.subnet();
    let mut allowed = vec![(subnet.network, subnet.broadcast())];
    if !subnet.contains(phone) {
        allowed.push((phone, phone));
    }
    let mut rules = vec![Cmd::new(
        "netsh",
        &[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={FW_RULE}"),
            "dir=out",
            "action=block",
            &format!("localip={}", net.addr),
            &format!("remoteip={}", fw_blocked_ranges(&allowed)),
        ],
    )];
    // The phone's tethering DNS proxy would answer outside the tunnel.
    if !dns.contains(&IpAddr::V4(net.gateway)) {
        for proto in ["UDP", "TCP"] {
            rules.push(Cmd::new(
                "netsh",
                &[
                    "advfirewall",
                    "firewall",
                    "add",
                    "rule",
                    &format!("name={FW_RULE}"),
                    "dir=out",
                    "action=block",
                    &format!("protocol={proto}"),
                    &format!("remoteip={}", net.gateway),
                    "remoteport=53",
                ],
            ));
        }
    }
    rules
}

/// Interface aliases end up inside a single-quoted PowerShell string.
fn valid_alias(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 256
        && !s.chars().any(|c| c.is_control() || "'\"`$;|&<>".contains(c))
}

fn route_add(family: &str, prefix: &str, iface: &str, nexthop: &str) -> Cmd {
    Cmd::new(
        "netsh",
        &[
            "interface",
            family,
            "add",
            "route",
            &format!("prefix={prefix}"),
            &format!("interface={iface}"),
            &format!("nexthop={nexthop}"),
            "metric=1",
            "store=active",
        ],
    )
}

impl Platform for Windows {
    fn is_admin(&self) -> bool {
        // `net session` succeeds only in an elevated process.
        std::process::Command::new("net")
            .arg("session")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }

    fn admin_hint(&self) -> &'static str {
        "관리자 권한 명령 프롬프트/PowerShell 에서 다시 실행하세요 (우클릭 → 관리자 권한으로 실행)."
    }

    fn state_path(&self) -> PathBuf {
        let base = std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        base.join("tb").join("tb.state")
    }

    fn detect(&self, r: &Runner) -> Result<NetInfo> {
        let out = r.query_ok(&powershell(&detect_script()))?;
        parse_detect(&out).ok_or_else(|| {
            anyhow!("기본 경로를 찾지 못했습니다. 폰 핫스팟(Wi-Fi 또는 USB)에 연결되어 있는지 확인하세요.")
        })
    }

    fn connected(&self, r: &Runner, net: &NetInfo) -> Result<bool> {
        let script = format!(
            "$ErrorActionPreference='Stop'; Get-NetIPConfiguration -InterfaceIndex {} -ErrorAction SilentlyContinue | Where-Object {{ $_.NetAdapter.Status -eq 'Up' -and $_.IPv4Address.IPAddress -contains '{}' -and $_.IPv4DefaultGateway.NextHop -contains '{}' }} | ForEach-Object {{ 'connected' }}",
            net.ifindex, net.addr, net.gateway
        );
        Ok(r.query_ok(&powershell(&script))?.trim() == "connected")
    }

    fn configure(&self, r: &Runner, ctx: &UpCtx, j: &mut Journal) -> Result<()> {
        let tun = ctx.tun.as_str();
        if ctx.capture_scoped || ctx.takeover_default {
            eprintln!("  참고: --capture-scoped / --takeover-default 는 macOS 전용이라 무시합니다.");
        }

        println!("• TUN IPv6 주소 설정 ({tun})");
        let v6 = r.mutate(&Cmd::new(
            "netsh",
            &[
                "interface",
                "ipv6",
                "add",
                "address",
                &format!("interface={tun}"),
                &format!("address={TUN_V6_ADDR}/{TUN_V6_PREFIX}"),
                "store=active",
            ],
        ))?;
        if !v6.ok {
            eprintln!("  경고: TUN 에 IPv6 주소를 붙이지 못했습니다: {}", v6.stdout.trim());
        }

        println!("• 기본 경로를 터널로 (IPv4/IPv6, 원래 default 는 그대로 둠)");
        for dest in HALF_ROUTES_V4 {
            j.push("route-del", &["ipv4", dest, tun])?;
            r.mutate_ok(&route_add("ipv4", dest, tun, &TUN_V4_PEER.to_string()))?;
        }
        for dest in HALF_ROUTES_V6 {
            j.push("route-del", &["ipv6", dest, tun])?;
            let out = r.mutate(&route_add("ipv6", dest, tun, TUN_V6_PEER))?;
            if !out.ok {
                eprintln!("  경고: IPv6 경로 {dest} 추가 실패: {}", out.stdout.trim());
            }
        }

        if !ctx.net.subnet().contains(ctx.phone) && !ctx.phone.is_loopback() {
            println!("• 프록시 {} 는 핫스팟 서브넷 밖 → 호스트 경로 추가", ctx.phone);
            let prefix = format!("{}/32", ctx.phone);
            let idx = ctx.net.ifindex.to_string();
            j.push("route-del", &["ipv4", &prefix, &idx])?;
            r.mutate_ok(&route_add("ipv4", &prefix, &idx, &ctx.net.gateway.to_string()))?;
        }

        if ctx.killswitch {
            println!("• 킬 스위치 (Windows 방화벽 규칙 {FW_RULE})");
            let profile = r.query(&Cmd::new("netsh", &["advfirewall", "show", "currentprofile", "state"]))?;
            if profile.stdout.to_ascii_uppercase().contains("OFF") {
                eprintln!("  경고: Windows 방화벽이 꺼져 있어 킬 스위치 규칙이 적용되지 않습니다.");
            }
            if !j.state.undo.iter().any(|op| op.kind == "fw-del") {
                j.push("fw-del", &[])?;
            }
            for rule in fw_rules(&ctx.net, ctx.phone, &ctx.dns) {
                r.mutate_ok(&rule)?;
            }

            // A removed USB adapter cannot be re-bound during teardown.
            // Use the same display name so fw-del also removes this rule.
            r.mutate_ok(&powershell(&format!(
                "$ErrorActionPreference = 'Stop'; \
                 $nic = Get-NetAdapter -InterfaceIndex {}; \
                 New-NetFirewallRule -DisplayName '{FW_RULE}' -Direction Outbound -Action Block \
                 -InterfaceAlias $nic.Name -RemoteAddress '::/1','8000::/1' | Out-Null",
                ctx.net.ifindex
            )))?;
        } else {
            println!("• 킬 스위치 사용 안 함 (--no-killswitch)");
        }

        println!(
            "• DNS → {} (TUN 어댑터에 설정됨)",
            ctx.dns.iter().map(|d| d.to_string()).collect::<Vec<_>>().join(", ")
        );
        j.push("dns-flush", &[])?;
        let _ = r.mutate(&Cmd::new("ipconfig", &["/flushdns"]))?;
        Ok(())
    }

    fn undo_cmds(&self, op: &UndoOp) -> Result<Vec<Cmd>> {
        let a = &op.args;
        match op.kind.as_str() {
            "route-del" => {
                let [family, prefix, iface] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                let iface_ok = iface == TUN_NAME || (!iface.is_empty() && iface.chars().all(|c| c.is_ascii_digit()));
                if !(family == "ipv4" || family == "ipv6") || !valid_cidr(prefix) || !iface_ok {
                    bail!("잘못된 인자");
                }
                Ok(vec![Cmd::new(
                    "netsh",
                    &[
                        "interface",
                        family,
                        "delete",
                        "route",
                        &format!("prefix={prefix}"),
                        &format!("interface={iface}"),
                        "store=active",
                    ],
                )])
            }
            "fw-del" => Ok(vec![Cmd::new(
                "netsh",
                &["advfirewall", "firewall", "delete", "rule", &format!("name={FW_RULE}")],
            )]),
            "v6-enable" => {
                let [alias] = a.as_slice() else {
                    bail!("인자 개수가 맞지 않습니다");
                };
                if !valid_alias(alias) {
                    bail!("잘못된 어댑터 이름");
                }
                Ok(vec![powershell(&format!(
                    "Enable-NetAdapterBinding -InterfaceAlias '{alias}' -ComponentID ms_tcpip6"
                ))])
            }
            "dns-flush" => Ok(vec![Cmd::new("ipconfig", &["/flushdns"])]),
            other => bail!("알 수 없는 복구 항목 종류: {other}"),
        }
    }

    fn stateless_cleanup(&self) -> Vec<Cmd> {
        vec![Cmd::new(
            "netsh",
            &["advfirewall", "firewall", "delete", "rule", &format!("name={FW_RULE}")],
        )]
    }

    fn pid_alive(&self, pid: u32) -> bool {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH", "/FO", "CSV"])
            .output();
        match out {
            Ok(o) => String::from_utf8_lossy(&o.stdout).contains(&format!("\"{pid}\"")),
            Err(_) => false,
        }
    }

    fn status(&self, r: &Runner, _state: Option<&State>) -> Result<()> {
        let route = r.query(&powershell(
            "(Find-NetRoute -RemoteIPAddress 1.1.1.1 | Select-Object -First 1).InterfaceAlias",
        ))?;
        let via = route.stdout.trim();
        println!(
            "인터넷 경로   : 1.1.1.1 → {} {}",
            if via.is_empty() { "(경로 없음)" } else { via },
            if via == TUN_NAME { "(터널 경유)" } else { "(터널 아님: 폰 NAT 로 직접)" }
        );
        let fw = r.query(&Cmd::new(
            "netsh",
            &["advfirewall", "firewall", "show", "rule", &format!("name={FW_RULE}")],
        ))?;
        println!("킬 스위치     : {}", if fw.ok { "방화벽 규칙 있음" } else { "없음" });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net() -> NetInfo {
        NetInfo {
            gateway: "192.168.43.1".parse().unwrap(),
            iface: "Wi-Fi".into(),
            ifindex: 12,
            addr: "192.168.43.57".parse().unwrap(),
            prefix: 24,
            service: None,
        }
    }

    #[test]
    fn detect_line() {
        let n = parse_detect("\r\n192.168.43.1|12|Wi-Fi|192.168.43.57|24\r\n").unwrap();
        assert_eq!(n, net());
        let n = parse_detect("172.20.10.1|7|이더넷 2|172.20.10.3|28\n").unwrap();
        assert_eq!(n.iface, "이더넷 2");
        assert_eq!(n.subnet().to_string(), "172.20.10.0/28");
        assert!(parse_detect("").is_none());
        assert!(parse_detect("garbage").is_none());
        assert!(parse_detect("a|b|c|d|e").is_none());
        assert!(parse_detect("192.168.43.1|12|Wi-Fi|192.168.43.57|99").is_none());
    }

    #[test]
    fn detect_script_mentions_our_adapter() {
        let s = detect_script();
        assert!(s.contains("Get-NetRoute"));
        assert!(s.contains("'tb0'"));
        assert!(s.contains("'{0}|{1}|{2}|{3}|{4}'"));
    }

    #[test]
    fn blocked_ranges_are_the_complement() {
        let a = |s: &str| s.parse::<Ipv4Addr>().unwrap();
        assert_eq!(
            fw_blocked_ranges(&[(a("192.168.43.0"), a("192.168.43.255"))]),
            "1.0.0.0-192.168.42.255,192.168.44.0-223.255.255.255"
        );
        // two allowed ranges, given out of order
        assert_eq!(
            fw_blocked_ranges(&[(a("192.168.43.0"), a("192.168.43.255")), (a("10.0.0.5"), a("10.0.0.5"))]),
            "1.0.0.0-10.0.0.4,10.0.0.6-192.168.42.255,192.168.44.0-223.255.255.255"
        );
        // allowed range touching the lower / upper bound
        assert_eq!(fw_blocked_ranges(&[(a("1.0.0.0"), a("1.255.255.255"))]), "2.0.0.0-223.255.255.255");
        assert_eq!(fw_blocked_ranges(&[(a("223.0.0.0"), a("223.255.255.255"))]), "1.0.0.0-222.255.255.255");
        assert_eq!(fw_blocked_ranges(&[]), "1.0.0.0-223.255.255.255");
        // overlapping allowed ranges
        assert_eq!(
            fw_blocked_ranges(&[(a("10.0.0.0"), a("10.0.0.255")), (a("10.0.0.128"), a("10.0.1.255"))]),
            "1.0.0.0-9.255.255.255,10.0.2.0-223.255.255.255"
        );
    }

    #[test]
    fn firewall_rules() {
        let dns = ["1.1.1.1".parse().unwrap()];
        let rules = fw_rules(&net(), "192.168.43.1".parse().unwrap(), &dns);
        assert_eq!(rules.len(), 3);
        assert_eq!(
            rules[0].display(),
            "netsh advfirewall firewall add rule name=tb-killswitch dir=out action=block localip=192.168.43.57 remoteip=1.0.0.0-192.168.42.255,192.168.44.0-223.255.255.255"
        );
        assert!(rules[1].display().ends_with("protocol=UDP remoteip=192.168.43.1 remoteport=53"));
        assert!(rules[2].display().ends_with("protocol=TCP remoteip=192.168.43.1 remoteport=53"));
        // user explicitly wants the gateway resolver: no DNS block
        let dns = ["192.168.43.1".parse().unwrap()];
        assert_eq!(fw_rules(&net(), "192.168.43.1".parse().unwrap(), &dns).len(), 1);
        // phone outside the subnet stays reachable
        let rules = fw_rules(&net(), "10.9.9.9".parse().unwrap(), &dns);
        assert!(rules[0].display().contains("remoteip=1.0.0.0-10.9.9.8,10.9.9.10-192.168.42.255,"));
    }

    #[test]
    fn undo_commands() {
        let p = Windows;
        let c = p.undo_cmds(&UndoOp::new("route-del", &["ipv4", "0.0.0.0/1", "tb0"])).unwrap();
        assert_eq!(
            c[0].display(),
            "netsh interface ipv4 delete route prefix=0.0.0.0/1 interface=tb0 store=active"
        );
        let c = p.undo_cmds(&UndoOp::new("route-del", &["ipv4", "10.9.9.9/32", "12"])).unwrap();
        assert!(c[0].display().contains("interface=12"));
        let c = p.undo_cmds(&UndoOp::new("fw-del", &[])).unwrap();
        assert_eq!(c[0].display(), "netsh advfirewall firewall delete rule name=tb-killswitch");
        let c = p.undo_cmds(&UndoOp::new("v6-enable", &["Wi-Fi 2"])).unwrap();
        assert!(c[0].args.last().unwrap().contains("Enable-NetAdapterBinding -InterfaceAlias 'Wi-Fi 2'"));
    }

    #[test]
    fn undo_rejects_tampered_arguments() {
        let p = Windows;
        for op in [
            UndoOp::new("route-del", &["ipv4", "0.0.0.0/1", "Wi-Fi & calc"]),
            UndoOp::new("route-del", &["ip", "0.0.0.0/1", "tb0"]),
            UndoOp::new("route-del", &["ipv4", "zzz", "tb0"]),
            UndoOp::new("v6-enable", &["x'; Remove-Item C:\\ -Recurse; '"]),
            UndoOp::new("v6-enable", &["a$(calc)"]),
            UndoOp::new("exec", &["cmd.exe"]),
        ] {
            assert!(p.undo_cmds(&op).is_err(), "should reject {op}");
        }
    }

    #[test]
    fn state_path_is_under_programdata() {
        let p = Windows.state_path();
        assert!(p.ends_with(std::path::Path::new("tb").join("tb.state")));
    }
}
