//! Operating-system integration: detecting the hotspot network, and applying /
//! undoing routes, DNS and firewall changes.
//!
//! Every mutation goes through [`Runner::mutate`], which in `--dry-run` mode
//! only prints the command. Every mutation is preceded by a [`Journal::push`]
//! of the typed [`UndoOp`] that reverts it, so the state file on disk always
//! knows how to restore the system, even after `kill -9`.

use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use anyhow::{bail, Context, Result};

use crate::state::{State, UndoOp};

#[cfg(any(target_os = "macos", test))]
pub mod macos;
#[cfg(any(windows, test))]
pub mod windows;

/// Address plan of the TUN interface. 198.18.0.0/15 is reserved for
/// benchmarking (RFC 2544) and does not collide with home, hotspot or VPN
/// ranges; fd7b:7462::/64 is a locally assigned ULA prefix.
pub const TUN_V4_ADDR: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 1);
pub const TUN_V4_PEER: Ipv4Addr = Ipv4Addr::new(198, 18, 0, 2);
pub const TUN_V6_ADDR: &str = "fd7b:7462::1";
pub const TUN_V6_PEER: &str = "fd7b:7462::2";
pub const TUN_V6_PREFIX: u8 = 64;

/// One external command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    pub prog: String,
    pub args: Vec<String>,
    pub stdin: Option<String>,
}

impl Cmd {
    pub fn new<S: AsRef<str>>(prog: &str, args: &[S]) -> Self {
        Self {
            prog: prog.to_string(),
            args: args.iter().map(|s| s.as_ref().to_string()).collect(),
            stdin: None,
        }
    }

    pub fn with_stdin(mut self, input: impl Into<String>) -> Self {
        self.stdin = Some(input.into());
        self
    }

    /// Shell-like rendering for logs and `--dry-run`.
    pub fn display(&self) -> String {
        let mut s = self.prog.clone();
        for a in &self.args {
            s.push(' ');
            if a.is_empty() || a.chars().any(|c| !(c.is_ascii_alphanumeric() || "-_./:=,%@+".contains(c))) {
                s.push('\'');
                s.push_str(&a.replace('\'', "'\\''"));
                s.push('\'');
            } else {
                s.push_str(a);
            }
        }
        s
    }
}

#[derive(Debug, Clone, Default)]
pub struct Output {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Longest a single external command may run. A hung `networksetup`,
/// `scutil` or `pfctl` must not make shutdown (and so `tb stop`) wait forever.
pub const COMMAND_TIMEOUT: Duration = Duration::from_secs(20);

/// Run `cmd`, killing it when it does not finish within `timeout`.
fn exec_with_timeout(cmd: &Cmd, timeout: Duration) -> Result<Output> {
    use std::io::{Read, Write};
    use std::sync::mpsc;

    let mut c = Command::new(&cmd.prog);
    c.args(&cmd.args).stdout(Stdio::piped()).stderr(Stdio::piped());
    c.stdin(if cmd.stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    let mut child = c
        .spawn()
        .with_context(|| format!("명령을 실행할 수 없습니다: {}", cmd.display()))?;
    if let Some(input) = &cmd.stdin {
        if let Some(mut si) = child.stdin.take() {
            // A command that exits early closes the pipe; its exit status
            // is what gets reported. Written from a thread so a command that
            // never reads cannot block us.
            let input = input.clone().into_bytes();
            std::thread::spawn(move || {
                let _ = si.write_all(&input);
            });
        }
    }
    let mut readers = Vec::new();
    for stream in [
        child.stdout.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
        child.stderr.take().map(|s| Box::new(s) as Box<dyn Read + Send>),
    ] {
        let (tx, rx) = mpsc::channel();
        if let Some(mut stream) = stream {
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let _ = stream.read_to_end(&mut buf);
                let _ = tx.send(buf);
            });
        }
        readers.push(rx);
    }
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                bail!("명령이 {}초 안에 끝나지 않아 중단했습니다: {}", timeout.as_secs(), cmd.display());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(e) => {
                return Err(e).with_context(|| format!("명령 결과를 읽을 수 없습니다: {}", cmd.display()));
            }
        }
    };
    // A grandchild may keep the pipe open; do not wait for it indefinitely.
    let collect = |rx: &mpsc::Receiver<Vec<u8>>| rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    let stdout = collect(&readers[0]);
    let stderr = collect(&readers[1]);
    Ok(Output {
        ok: status.success(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

/// Executes commands; knows about dry-run.
#[derive(Debug, Clone, Copy)]
pub struct Runner {
    pub dry_run: bool,
    pub verbose: bool,
}

impl Runner {
    pub fn new(dry_run: bool, verbose: bool) -> Self {
        Self { dry_run, verbose }
    }

    fn exec(&self, cmd: &Cmd) -> Result<Output> {
        exec_with_timeout(cmd, COMMAND_TIMEOUT)
    }

    /// Run a read-only command. Executed even in dry-run mode.
    pub fn query(&self, cmd: &Cmd) -> Result<Output> {
        if self.verbose {
            eprintln!("  ? {}", cmd.display());
        }
        self.exec(cmd)
    }

    /// Like [`query`](Self::query) but a non-zero exit status is an error.
    pub fn query_ok(&self, cmd: &Cmd) -> Result<String> {
        let out = self.query(cmd)?;
        if !out.ok {
            bail!("명령 실패: {}\n{}", cmd.display(), out.stderr.trim());
        }
        Ok(out.stdout)
    }

    /// Run a command that changes the system. In dry-run mode it is only
    /// printed and an empty successful output is returned.
    pub fn mutate(&self, cmd: &Cmd) -> Result<Output> {
        if self.dry_run {
            println!("  [dry-run] {}", cmd.display());
            if let Some(input) = &cmd.stdin {
                for line in input.lines() {
                    println!("  [dry-run]   | {line}");
                }
            }
            return Ok(Output {
                ok: true,
                ..Output::default()
            });
        }
        if self.verbose {
            eprintln!("  $ {}", cmd.display());
        }
        self.exec(cmd)
    }

    /// [`mutate`](Self::mutate) where failure aborts the setup.
    pub fn mutate_ok(&self, cmd: &Cmd) -> Result<Output> {
        let out = self.mutate(cmd)?;
        if !out.ok {
            bail!(
                "명령 실패: {}\n{}",
                cmd.display(),
                format!("{}{}", out.stdout, out.stderr).trim()
            );
        }
        Ok(out)
    }
}

/// What was detected about the hotspot link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetInfo {
    /// Default gateway = the phone.
    pub gateway: Ipv4Addr,
    /// Physical interface name (macOS: `en0`; Windows: interface alias).
    pub iface: String,
    /// Interface index (macOS: for IP_BOUND_IF; Windows: for netsh).
    pub ifindex: u32,
    /// Our IPv4 address on the hotspot link and its prefix length.
    pub addr: Ipv4Addr,
    pub prefix: u8,
    /// macOS network service name owning the interface (for `networksetup`).
    pub service: Option<String>,
}

impl NetInfo {
    pub fn subnet(&self) -> Ipv4Net {
        Ipv4Net::new(self.addr, self.prefix)
    }
}

/// Minimal IPv4 network arithmetic (avoids a dependency).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ipv4Net {
    pub network: Ipv4Addr,
    pub prefix: u8,
}

impl Ipv4Net {
    pub fn new(addr: Ipv4Addr, prefix: u8) -> Self {
        let prefix = prefix.min(32);
        let mask = Self::mask_bits(prefix);
        Self {
            network: Ipv4Addr::from(u32::from(addr) & mask),
            prefix,
        }
    }

    fn mask_bits(prefix: u8) -> u32 {
        if prefix == 0 {
            0
        } else {
            u32::MAX << (32 - prefix as u32)
        }
    }

    pub fn netmask(&self) -> Ipv4Addr {
        Ipv4Addr::from(Self::mask_bits(self.prefix))
    }

    pub fn broadcast(&self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.network) | !Self::mask_bits(self.prefix))
    }

    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & Self::mask_bits(self.prefix) == u32::from(self.network)
    }

    /// Prefix length of a dotted or hex (`0xffffff00`) netmask.
    pub fn prefix_from_mask(mask: &str) -> Option<u8> {
        let bits = if let Some(hex) = mask.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()?
        } else {
            u32::from(mask.parse::<Ipv4Addr>().ok()?)
        };
        if bits.leading_ones() + bits.trailing_zeros() != 32 {
            return None;
        }
        Some(bits.leading_ones() as u8)
    }
}

impl std::fmt::Display for Ipv4Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix)
    }
}

/// Everything `configure` needs to know.
#[derive(Debug, Clone)]
pub struct UpCtx {
    pub net: NetInfo,
    /// Name of the TUN interface (`utunN` / `tb0`).
    pub tun: String,
    pub phone: Ipv4Addr,
    pub port: u16,
    pub dns: Vec<IpAddr>,
    pub killswitch: bool,
    pub capture_scoped: bool,
    pub takeover_default: bool,
    /// macOS: publish the TUN as the primary network service in SCDynamicStore.
    pub primary_service: bool,
    /// macOS: keep PrimaryRank=Never on the hotspot service even while no VPN
    /// is connecting/connected (default: only while a VPN is active).
    pub primary_always: bool,
}

/// Records undo operations and keeps the on-disk state file current.
pub struct Journal {
    pub state: State,
    path: PathBuf,
    persist: bool,
}

impl Journal {
    pub fn new(path: PathBuf, state: State, persist: bool) -> Self {
        Self { state, path, persist }
    }

    /// Record how to undo the mutation that is about to run.
    pub fn push(&mut self, kind: &str, args: &[&str]) -> Result<()> {
        self.state.undo.push(UndoOp::new(kind, args));
        self.save()
    }

    pub fn save(&self) -> Result<()> {
        if self.persist {
            self.state
                .save(&self.path)
                .with_context(|| format!("상태 파일을 쓸 수 없습니다: {}", self.path.display()))?;
        }
        Ok(())
    }

    pub fn path(&self) -> &PathBuf {
        &self.path
    }
}

/// OS-specific behaviour. Implemented for macOS and Windows.
pub trait Platform {
    /// Root / Administrator?
    fn is_admin(&self) -> bool;
    /// How to obtain the needed privileges (Korean, shown in errors).
    fn admin_hint(&self) -> &'static str;
    /// Where the crash-recovery state file lives.
    fn state_path(&self) -> PathBuf;
    /// Find the default route's gateway/interface (read-only).
    fn detect(&self, r: &Runner) -> Result<NetInfo>;
    fn connected(&self, r: &Runner, net: &NetInfo) -> Result<bool>;
    fn prepare_wait(&self, _: &Runner, _: &str, _: u16, _: &mut Journal) -> Result<()> {
        anyhow::bail!("--wait 는 macOS에서만 지원합니다.")
    }
    /// Assign TUN addresses, routes, DNS and firewall rules.
    fn configure(&self, r: &Runner, ctx: &UpCtx, j: &mut Journal) -> Result<()>;
    /// Commands that revert one recorded operation. Arguments come from the
    /// state file and must be validated here.
    fn undo_cmds(&self, op: &UndoOp) -> Result<Vec<Cmd>>;
    fn recovery_commands(&self, _r: &Runner, op: &UndoOp) -> Result<Vec<Cmd>> {
        self.undo_cmds(op)
    }
    /// Best-effort cleanup that needs no state (used by `tb down`).
    fn stateless_cleanup(&self) -> Vec<Cmd>;
    /// Is a process with this pid alive?
    fn pid_alive(&self, pid: u32) -> bool;
    /// Print platform details for `tb status`.
    fn status(&self, r: &Runner, state: Option<&State>) -> Result<()>;
    /// Called every few seconds while the tunnel is up, to re-assert settings
    /// that other parts of the system may undo. Must be cheap and idempotent.
    fn maintain(&self, _r: &Runner, _ctx: &UpCtx) -> Result<()> {
        Ok(())
    }
}

/// Undo commands that are expected to fail harmlessly: route deletions (the
/// routes vanish on their own when the TUN interface is destroyed) and cache
/// flushes. Re-adding the original default route is *not* in this set.
fn failure_is_harmless(kind: &str, cmd: &Cmd) -> bool {
    match kind {
        "dns-flush" => true,
        "route-del" | "hostroute-del" | "default-restore" => cmd.args.iter().any(|a| a == "delete"),
        _ => false,
    }
}

/// Revert everything recorded in `state`, newest first. Never fails: each
/// problem is reported and the remaining operations still run. Returns the
/// number of operations that could not be reverted.
pub fn teardown(p: &dyn Platform, r: &Runner, state: &State) -> usize {
    let mut problems = 0;
    for op in state.undo.iter().rev() {
        let cmds = match p.recovery_commands(r, op) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("  경고: 상태 파일의 복구 항목을 건너뜁니다 ({op}): {e:#}");
                problems += 1;
                continue;
            }
        };
        for cmd in cmds {
            match r.mutate(&cmd) {
                Ok(out) if out.ok => {}
                Ok(out) => {
                    let detail = format!("{}{}", out.stdout, out.stderr);
                    if failure_is_harmless(&op.kind, &cmd) {
                        if r.verbose {
                            eprintln!("  참고: {} → {}", cmd.display(), detail.trim());
                        }
                    } else {
                        eprintln!("  경고: 복구 명령 실패: {}\n    {}", cmd.display(), detail.trim());
                        problems += 1;
                    }
                }
                Err(e) => {
                    eprintln!("  경고: {e:#}");
                    problems += 1;
                }
            }
        }
    }
    problems
}

/// The platform this binary was built for.
#[cfg(target_os = "macos")]
pub fn platform() -> Box<dyn Platform> {
    Box::new(macos::MacOs)
}

#[cfg(windows)]
pub fn platform() -> Box<dyn Platform> {
    Box::new(windows::Windows)
}

#[cfg(not(any(target_os = "macos", windows)))]
pub fn platform() -> Box<dyn Platform> {
    compile_error!("tb supports macOS and Windows only");
}

/// Validation helpers shared by the platform modules for state-file input.
pub(crate) fn valid_ifname(s: &str) -> bool {
    !s.is_empty() && s.len() <= 32 && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
}

pub(crate) fn valid_cidr(s: &str) -> bool {
    match s.split_once('/') {
        Some((ip, len)) => match (ip.parse::<IpAddr>(), len.parse::<u8>()) {
            (Ok(IpAddr::V4(_)), Ok(l)) => l <= 32,
            (Ok(IpAddr::V6(_)), Ok(l)) => l <= 128,
            _ => false,
        },
        None => false,
    }
}

pub(crate) fn valid_ip(s: &str) -> bool {
    s.parse::<IpAddr>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4net_math() {
        let n = Ipv4Net::new("172.20.10.2".parse().unwrap(), 28);
        assert_eq!(n.to_string(), "172.20.10.0/28");
        assert_eq!(n.netmask().to_string(), "255.255.255.240");
        assert_eq!(n.broadcast().to_string(), "172.20.10.15");
        assert!(n.contains("172.20.10.1".parse().unwrap()));
        assert!(!n.contains("172.20.10.16".parse().unwrap()));
        let all = Ipv4Net::new("1.2.3.4".parse().unwrap(), 0);
        assert_eq!(all.to_string(), "0.0.0.0/0");
        assert!(all.contains("255.255.255.255".parse().unwrap()));
        let host = Ipv4Net::new("1.2.3.4".parse().unwrap(), 32);
        assert_eq!(host.broadcast().to_string(), "1.2.3.4");
    }

    #[test]
    fn prefix_from_mask_forms() {
        assert_eq!(Ipv4Net::prefix_from_mask("0xfffffff0"), Some(28));
        assert_eq!(Ipv4Net::prefix_from_mask("0xffffff00"), Some(24));
        assert_eq!(Ipv4Net::prefix_from_mask("255.255.255.0"), Some(24));
        assert_eq!(Ipv4Net::prefix_from_mask("0x00000000"), Some(0));
        assert_eq!(Ipv4Net::prefix_from_mask("0xffffffff"), Some(32));
        assert_eq!(Ipv4Net::prefix_from_mask("255.0.255.0"), None);
        assert_eq!(Ipv4Net::prefix_from_mask("garbage"), None);
    }

    #[test]
    fn cmd_display_quotes_when_needed() {
        let c = Cmd::new("networksetup", &["-setdnsservers", "Belkin USB-C LAN", "1.1.1.1"]);
        assert_eq!(c.display(), "networksetup -setdnsservers 'Belkin USB-C LAN' 1.1.1.1");
        let c = Cmd::new("route", &["-n", "add", "-inet", "0.0.0.0/1", "-interface", "utun9"]);
        assert_eq!(c.display(), "route -n add -inet 0.0.0.0/1 -interface utun9");
    }

    #[test]
    fn validators() {
        assert!(valid_ifname("utun12"));
        assert!(valid_ifname("en0"));
        assert!(!valid_ifname("en0; rm -rf /"));
        assert!(!valid_ifname(""));
        assert!(valid_cidr("0.0.0.0/1"));
        assert!(valid_cidr("8000::/1"));
        assert!(!valid_cidr("0.0.0.0/33"));
        assert!(!valid_cidr("0.0.0.0"));
        assert!(valid_ip("fd7b:7462::1"));
        assert!(!valid_ip("1.2.3"));
    }

    #[test]
    fn runner_dry_run_does_not_execute() {
        let r = Runner::new(true, false);
        // A command that would fail loudly if it were really executed.
        let out = r.mutate(&Cmd::new("/nonexistent/definitely-not-here", &["x"])).unwrap();
        assert!(out.ok);
    }

    #[cfg(unix)]
    #[test]
    fn hung_command_is_killed_at_the_timeout() {
        let started = Instant::now();
        let err = exec_with_timeout(&Cmd::new("sleep", &["30"]), Duration::from_millis(300)).unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(format!("{err:#}").contains("끝나지 않아"));
        // A command that finishes in time is unaffected, large output included.
        let out = exec_with_timeout(&Cmd::new("sh", &["-c", "yes | head -c 300000"]), Duration::from_secs(10)).unwrap();
        assert_eq!(out.stdout.len(), 300000);
    }

    #[cfg(unix)]
    #[test]
    fn runner_executes_and_feeds_stdin() {
        let r = Runner::new(false, false);
        let out = r.mutate(&Cmd::new("cat", &[] as &[&str]).with_stdin("hello\n")).unwrap();
        assert!(out.ok);
        assert_eq!(out.stdout, "hello\n");
        let out = r.query(&Cmd::new("false", &[] as &[&str])).unwrap();
        assert!(!out.ok);
        assert!(r.query_ok(&Cmd::new("false", &[] as &[&str])).is_err());
    }
}
