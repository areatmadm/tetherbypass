//! `tb up` / `tb down` / `tb status` / `tb probe` orchestration.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context, Result};

use crate::engine::{self, EngineConfig, Stats};
use crate::netbind::{self, BindTo};
use crate::probe::{self, ProbeOpts};
use crate::state::State;
use crate::sys::{self, Journal, NetInfo, Platform, Runner, UpCtx};
use crate::waitstate::{self, WaitStatus};

#[derive(Debug, Clone)]
pub struct UpOpts {
    pub wait_wifi: bool,
    pub wait: Option<String>,
    pub phone: Option<Ipv4Addr>,
    pub port: u16,
    pub dns: Vec<IpAddr>,
    pub killswitch: bool,
    pub capture_scoped: bool,
    pub takeover_default: bool,
    pub primary_service: bool,
    pub primary_always: bool,
    pub mtu: u16,
    pub udp_timeout: u64,
    pub dry_run: bool,
    pub verbose: u8,
}

/// Name printed for the TUN interface when a dry run cannot create one.
#[cfg(target_os = "macos")]
const DRY_RUN_TUN: &str = "utunN";
#[cfg(windows)]
const DRY_RUN_TUN: &str = sys::windows::TUN_NAME;

/// Create the utun device. Only the device itself is created here (through
/// the kernel control socket, no external command); addresses and routes are
/// applied afterwards as explicit commands so `--dry-run` can show them.
#[cfg(target_os = "macos")]
fn create_tun(mtu: u16, _dns: &[IpAddr]) -> Result<(tun::AsyncDevice, String)> {
    use tun::AbstractDevice;
    let mut cfg = tun::Configuration::default();
    cfg.mtu(mtu).up();
    cfg.platform_config(|p| {
        // utun always prefixes packets with a 4-byte family header; the tun
        // crate strips/adds it for us (packet_information = true, its macOS
        // default). We add our own routes.
        p.enable_routing(false);
    });
    let dev = tun::create_as_async(&cfg).context("utun 장치를 만들 수 없습니다")?;
    let name = dev.tun_name().context("utun 장치 이름을 알 수 없습니다")?;
    Ok((dev, name))
}

/// Create the wintun adapter. UNVERIFIED (never run on Windows).
/// No `destination` is set on purpose: with one, the tun crate would install
/// a full default route through the adapter.
#[cfg(windows)]
fn create_tun(mtu: u16, dns: &[IpAddr]) -> Result<(tun::AsyncDevice, String)> {
    let name = sys::windows::TUN_NAME;
    let mut cfg = tun::Configuration::default();
    cfg.tun_name(name)
        .address(sys::TUN_V4_ADDR)
        .netmask((255, 255, 255, 252))
        .mtu(mtu)
        .metric(1)
        .up();
    let dns = dns.to_vec();
    cfg.platform_config(|p| {
        // Fixed GUID so Windows recognises the adapter across runs instead of
        // creating "Network N" profiles every time.
        p.device_guid(0x7462_0000_7465_7468_6572_6279_7061_7373_u128);
        p.dns_servers(&dns);
    });
    let dev = tun::create_as_async(&cfg).context(
        "wintun 어댑터를 만들 수 없습니다. wintun.dll (https://www.wintun.net) 이 tb.exe 와 같은 폴더에 있는지 확인하세요",
    )?;
    Ok((dev, name.to_string()))
}

/// State file location. `TB_STATE_FILE` overrides it, which lets `tb down
/// --dry-run` be tried against a hand-written file without privileges.
fn state_path(plat: &dyn Platform) -> std::path::PathBuf {
    match std::env::var_os("TB_STATE_FILE") {
        Some(p) if !p.is_empty() => p.into(),
        _ => plat.state_path(),
    }
}

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn bind_for(net: &NetInfo, phone: Ipv4Addr) -> BindTo {
    if phone.is_loopback() {
        // Local test proxy: must not be pinned to the physical interface.
        return BindTo::none();
    }
    BindTo {
        ifindex: Some(net.ifindex).filter(|i| *i != 0),
        local_v4: Some(net.addr),
    }
}

// Check only the original phone link. A VPN may change the default route,
// and a cellular outage should not count as a disconnected hotspot.
async fn wait_for_disconnect(proxy: SocketAddr, bind: &BindTo) {
    let mut failures = 0;
    loop {
        tokio::time::sleep(Duration::from_secs(2)).await;
        let check = async {
            let mut stream = netbind::tcp_connect(proxy, bind).await?;
            crate::socks5::handshake(&mut stream).await
        };
        if matches!(tokio::time::timeout(Duration::from_secs(2), check).await, Ok(Ok(()))) {
            failures = 0;
        } else {
            failures += 1;
            if failures == 3 {
                return;
            }
        }
    }
}

#[cfg(test)]
#[tokio::test]
async fn disconnect_requires_consecutive_failed_phone_checks() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let monitor = tokio::spawn(async move {
        wait_for_disconnect(proxy, &BindTo::none()).await;
    });
    // Two rejected checks followed by a successful greeting reset the count.
    for reply in [[5, 255], [5, 255], [5, 0]] {
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await.unwrap().unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        stream.write_all(&reply).await.unwrap();
    }
    drop(listener);
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(!monitor.is_finished());
    // On Windows even a closed loopback port can consume the full TCP timeout.
    tokio::time::timeout(Duration::from_secs(12), monitor).await.unwrap().unwrap();
}

fn describe(net: &NetInfo) -> String {
    format!(
        "게이트웨이 {} / 인터페이스 {}{} / 내 주소 {}/{}",
        net.gateway,
        net.iface,
        net.service.as_deref().map(|s| format!(" ({s})")).unwrap_or_default(),
        net.addr,
        net.prefix
    )
}

/// Reverts the recorded changes exactly once, also when `up` unwinds early.
struct Teardown {
    plat: Box<dyn Platform>,
    runner: Runner,
    journal: Journal,
    armed: bool,
}

impl Teardown {
    fn run(&mut self) -> Result<()> {
        if !self.armed {
            return Ok(());
        }
        self.armed = false;
        let problems = sys::teardown(self.plat.as_ref(), &self.runner, &self.journal.state);
        if self.runner.dry_run {
            println!("  [dry-run] 상태 파일 삭제: {}", self.journal.path().display());
            return Ok(());
        }
        if problems == 0 {
            State::remove(self.journal.path())?;
        } else {
            bail!(
                "  경고: 복구 중 문제가 {problems}건 있었습니다. 상태 파일을 남겨 둡니다: {} (`tb down` 으로 재시도)",
                self.journal.path().display()
            );
        }
        Ok(())
    }
}

impl Drop for Teardown {
    fn drop(&mut self) {
        if let Err(e) = self.run() {
            eprintln!("  경고: {e:#}");
        }
    }
}

/// Termination signals. Created *before* the system is modified so that a
/// Ctrl-C arriving in the middle of the setup is queued and leads to a normal
/// teardown instead of killing the process with changes half applied.
#[cfg(unix)]
struct Shutdown {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl Shutdown {
    fn new() -> Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};
        let ctx = "신호 처리기를 설치할 수 없습니다";
        Ok(Self {
            int: signal(SignalKind::interrupt()).context(ctx)?,
            term: signal(SignalKind::terminate()).context(ctx)?,
            hup: signal(SignalKind::hangup()).context(ctx)?,
        })
    }

    async fn wait(&mut self) -> &'static str {
        tokio::select! {
            _ = self.int.recv() => "Ctrl-C",
            _ = self.term.recv() => "SIGTERM",
            _ = self.hup.recv() => "SIGHUP",
        }
    }
}

#[cfg(windows)]
struct Shutdown {
    ctrl_c: tokio::signal::windows::CtrlC,
    ctrl_break: tokio::signal::windows::CtrlBreak,
    ctrl_close: tokio::signal::windows::CtrlClose,
}

#[cfg(windows)]
impl Shutdown {
    fn new() -> Result<Self> {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close};
        let ctx = "콘솔 신호 처리기를 설치할 수 없습니다";
        Ok(Self {
            ctrl_c: ctrl_c().context(ctx)?,
            ctrl_break: ctrl_break().context(ctx)?,
            ctrl_close: ctrl_close().context(ctx)?,
        })
    }

    async fn wait(&mut self) -> &'static str {
        tokio::select! {
            _ = self.ctrl_c.recv() => "Ctrl-C",
            _ = self.ctrl_break.recv() => "Ctrl-Break",
            _ = self.ctrl_close.recv() => "창 닫힘",
        }
    }
}

#[cfg(windows)]
async fn wait_wifi(o: &UpOpts) -> Result<Option<(NetInfo, bool)>> {
    let mut saw_hotspot = false;
    let mut last_hint: Option<std::time::Instant> = None;
    loop {
        let candidates = tokio::task::spawn_blocking(sys::windows::wifi_candidates).await??;
        if saw_hotspot && candidates.is_empty() {
            println!("Wi-Fi 연결이 끊겨 대기를 종료합니다.");
            return Ok(None);
        }
        let link_up = !candidates.is_empty();
        for net in candidates {
            saw_hotspot = true;
            let proxy = SocketAddr::new(net.gateway.into(), o.port);
            let mut opts = ProbeOpts::new(proxy, o.dns[0]);
            opts.bind = bind_for(&net, net.gateway);
            if let Ok(report) = probe::run(&opts).await {
                return Ok(Some((net, report.ipv6.unwrap_or(true))));
            }
        }
        // The link is up but no probe passed: tell the GUI why nothing happens.
        if link_up && last_hint.map_or(true, |t| t.elapsed() >= Duration::from_secs(10)) {
            println!("{}", crate::guictl::proxy_unreachable_message(o.port));
            last_hint = Some(std::time::Instant::now());
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
    }
}

/// Run the (blocking) network detection on a blocking thread, so a slow
/// system command cannot keep the signal handling from being polled.
async fn detect_off_thread(r: Runner) -> Result<NetInfo> {
    tokio::task::spawn_blocking(move || sys::platform().detect(&r))
        .await
        .context("네트워크 감지 작업이 중단되었습니다")?
}

pub async fn up(o: UpOpts) -> Result<()> {
    up_with_stop(o, None).await
}

async fn wait_for_stop(shutdown: &mut Shutdown, stop: Option<&tokio::sync::Notify>) -> &'static str {
    tokio::select! {
        signal = shutdown.wait() => signal,
        () = async {
            match stop {
                Some(stop) => stop.notified().await,
                None => std::future::pending().await,
            }
        } => "GUI 종료 요청",
    }
}

pub async fn up_with_stop(o: UpOpts, stop: Option<&tokio::sync::Notify>) -> Result<()> {
    let plat = sys::platform();
    let r = Runner::new(o.dry_run, o.verbose >= 1);
    if o.dns.is_empty() {
        bail!("--dns 에 DNS 서버를 하나 이상 지정하세요.");
    }
    if o.mtu < 1280 {
        bail!("--mtu 는 1280 이상이어야 합니다 (IPv6 최소 MTU).");
    }
    if o.dry_run {
        println!("== dry-run: 시스템을 바꾸지 않고, 실행할 명령만 출력합니다 ==");
    } else if !plat.is_admin() {
        bail!("tb up 은 관리자 권한이 필요합니다. {}", plat.admin_hint());
    }

    // Leftovers of a crashed run are reverted first, so detection below sees
    // the real network (and the previous DNS setting is the user's own).
    let path = state_path(plat.as_ref());
    // Keep concurrent starters from sharing a firewall anchor while probing.
    #[cfg(target_os = "macos")]
    let _lock = if !o.dry_run {
        Some(try_lock(&path)?.context("tb 잠금을 얻지 못했습니다. 실행 중인 tb를 확인하세요.")?)
    } else {
        None
    };
    match State::load(&path) {
        Ok(None) => {}
        Ok(Some(old)) => {
            // On macOS the lock above proves that no other `tb up` is alive, so
            // a live pid in the file is a reused one (the state is stale).
            #[cfg(target_os = "macos")]
            let owner_alive = _lock.is_none() && plat.pid_alive(old.pid);
            #[cfg(not(target_os = "macos"))]
            let owner_alive = plat.pid_alive(old.pid);
            if old.pid != std::process::id() && owner_alive {
                bail!(
                    "tb up 이 이미 실행 중입니다 (pid {}). 먼저 그쪽을 Ctrl-C 로 종료하세요.\n\
                     실행 중이 아닌데 이 메시지가 나오면 `tb down --force` 로 정리하세요.",
                    old.pid
                );
            }
            println!("• 이전 실행이 남긴 설정 발견 (pid {}, 비정상 종료) → 먼저 복구", old.pid);
            if sys::teardown(plat.as_ref(), &r, &old) != 0 {
                bail!("이전 설정 복구에 실패했습니다. tb down 으로 재시도하세요.");
            }
            if !o.dry_run {
                State::remove(&path)?;
            }
        }
        Err(e) => bail!(
            "{e:#}\n상태 파일이 손상된 것 같습니다. 내용을 확인한 뒤 지우고 다시 실행하세요: {}",
            path.display()
        ),
    }

    let mut shutdown = Shutdown::new()?;
    let state = State {
        pid: std::process::id(),
        tun: "waiting".into(),
        iface: if o.wait_wifi { "Wi-Fi".into() } else { o.wait.clone().unwrap_or_default() },
        phone: o.phone.unwrap_or(Ipv4Addr::UNSPECIFIED).to_string(),
        started: now_secs(),
        reason: Vec::new(),
        undo: Vec::new(),
    };
    let mut guard = Teardown {
        plat,
        runner: r,
        journal: Journal::new(path, state, !o.dry_run),
        armed: false,
    };
    if let Some(iface) = &o.wait {
        if !o.killswitch || o.port == 0 {
            bail!("대기 모드에는 킬 스위치와 유효한 포트가 필요합니다.");
        }
        guard.armed = true;
        guard.plat.prepare_wait(&r, iface, o.port, &mut guard.journal)?;
        println!("• {iface} 방화벽 적용 후 핫스팟 대기 (Ctrl-C 로 복구)");
        if o.dry_run {
            return guard.run();
        }
    }

    if o.wait_wifi {
        #[cfg(windows)]
        {
            guard.armed = true;
            sys::windows::arm_wifi(&r, &mut guard.journal)?;
            println!("Wi-Fi 외부 통신 차단 중. 폰 핫스팟에 연결하세요. 취소는 Ctrl-C.");
        }
        #[cfg(not(windows))]
        bail!("Wi-Fi 대기는 Windows 전용입니다.");
    }

    let ready = async {
        #[cfg(windows)]
        if o.wait_wifi {
            return Ok(wait_wifi(&o).await?.map(|(net, ipv6)| {
                let phone = net.gateway;
                let bind = bind_for(&net, phone);
                let proxy = SocketAddr::new(phone.into(), o.port);
                (net, phone, proxy, bind, ipv6)
            }));
        }
        let mut last_status: Option<WaitStatus> = None;
        let mut last_desc = String::new();
        loop {
            let mut cur: Option<WaitStatus> = None;
            let attempt = async {
                let det = detect_off_thread(r).await;
                if let Some(iface) = &o.wait {
                    let st = waitstate::evaluate(det.as_ref().ok(), iface, o.phone, o.port, None, None);
                    if matches!(st, WaitStatus::NeedProbe { .. }) {
                        publish_wait(&mut guard.journal, &mut last_status, st);
                    } else {
                        let msg = st.describe();
                        cur = Some(st);
                        match &det {
                            Err(e) => bail!("{msg} ({e:#})"),
                            Ok(_) => bail!("{msg}"),
                        }
                    }
                }
                let net = det?;
                let phone = o.phone.unwrap_or(net.gateway);
                if phone.is_loopback() && !o.dry_run {
                    bail!("루프백 주소는 프록시로 쓸 수 없습니다.");
                }
                let proxy = SocketAddr::new(phone.into(), o.port);
                let desc = format!("• {} / 프록시 {proxy}", describe(&net));
                // While waiting this runs once per second: print on change only.
                if o.wait.is_none() || desc != last_desc {
                    println!("{desc}");
                    last_desc = desc;
                }
                let mut opts = ProbeOpts::new(proxy, o.dns[0]);
                opts.bind = bind_for(&net, phone);
                let probed = probe::run(&opts).await;
                let ipv6 = match probed {
                    Ok(report) => report.ipv6.unwrap_or(true),
                    Err(e) if o.dry_run => {
                        println!("  경고: 프록시 점검 실패 (dry-run): {e:#}");
                        true
                    }
                    Err(e) => {
                        if let Some(iface) = &o.wait {
                            let res = Err(format!("{e:#}"));
                            cur = Some(waitstate::evaluate(Some(&net), iface, o.phone, o.port, Some(&res), None));
                        }
                        return Err(e);
                    }
                };
                if let Some(iface) = &o.wait {
                    let again = detect_off_thread(r).await.ok();
                    let ok = Ok(());
                    let st = waitstate::evaluate(Some(&net), iface, o.phone, o.port, Some(&ok), Some(again.as_ref()));
                    let changed = st == WaitStatus::LinkChanged;
                    cur = Some(st);
                    if changed {
                        bail!("점검 중 네트워크가 바뀌었습니다.");
                    }
                }
                Ok((net, phone, proxy, opts.bind, ipv6))
            }.await;
            if let Some(st) = cur {
                publish_wait(&mut guard.journal, &mut last_status, st);
            }
            match attempt {
                Err(e) if o.wait.is_some() => {
                    log::debug!("핫스팟 대기: {e:#}");
                    tokio::time::sleep(Duration::from_secs(1)).await;
                }
                result => return result.map(Some),
            }
        }
    };
    let ready = tokio::select! {
        result = ready => result?,
        _ = wait_for_stop(&mut shutdown, stop) => return guard.run(),
    };

    let Some((net, phone, proxy, bind, ipv6_ok)) = ready else {
        return guard.run();
    };

    // A stop request that arrived while the last probe was finishing must win:
    // never create the TUN or apply routes/DNS/firewall after it.
    tokio::select! {
        biased;
        sig = wait_for_stop(&mut shutdown, stop) => {
            println!("\n{sig} 수신 → 설정을 적용하지 않고 종료합니다.");
            return guard.run();
        }
        () = std::future::ready(()) => {}
    }

    let (device, tun_name) = if o.dry_run {
        println!("• TUN 장치 생성");
        println!("  [dry-run] TUN 장치 생성 (명령 없이 OS API 사용, MTU {}): {DRY_RUN_TUN}", o.mtu);
        (None, DRY_RUN_TUN.to_string())
    } else {
        let (dev, name) = create_tun(o.mtu, &o.dns)?;
        println!("• TUN 장치 생성: {name} (MTU {})", o.mtu);
        (Some(dev), name)
    };

    guard.journal.state.iface = net.iface.clone();
    guard.journal.state.phone = phone.to_string();
    guard.armed = true;
    guard.journal.save()?;

    let ctx = UpCtx {
        net: net.clone(),
        tun: tun_name.clone(),
        phone,
        port: o.port,
        dns: o.dns.clone(),
        killswitch: o.killswitch,
        capture_scoped: o.capture_scoped && o.killswitch,
        takeover_default: o.takeover_default,
        primary_service: o.primary_service,
        primary_always: o.primary_always,
    };
    if o.capture_scoped && !o.killswitch {
        eprintln!("  참고: --capture-scoped 는 킬 스위치(pf)의 일부라 --no-killswitch 와 함께 쓰면 무시됩니다.");
    }
    if let Err(e) = guard.plat.configure(&r, &ctx, &mut guard.journal) {
        eprintln!("설정 중 오류가 발생해 변경 사항을 되돌립니다.");
        if let Err(restore) = guard.run() {
            return Err(e.context(format!("네트워크 복구 실패: {restore:#}")));
        }
        return Err(e);
    }

    guard.journal.state.tun = tun_name;
    guard.journal.save()?;

    let Some(device) = device else {
        println!("\n== 종료(Ctrl-C) 또는 `tb down` 때 실행될 복구 명령 ==");
        return guard.run();
    };

    if let Some(n) = netbind::raise_fd_limit() {
        log::debug!("열 수 있는 파일 수 한도: {n}");
    }
    let mut ecfg = EngineConfig::new(proxy);
    ecfg.mtu = o.mtu;
    ecfg.udp_timeout = Duration::from_secs(o.udp_timeout.max(5));
    ecfg.bind = bind.clone();
    ecfg.ipv6 = ipv6_ok;
    let stats = Arc::new(Stats::default());

    println!("\n터널 동작 중: 이 PC 의 모든 트래픽이 {proxy} (폰) 을 거칩니다. 종료하려면 Ctrl-C.");
    // Re-assert settings that the OS may undo while we run (see
    // Platform::maintain). Runs blocking commands off the engine's task.
    let maint_ctx = ctx.clone();
    let maint_stop = Arc::new(tokio::sync::Notify::new());
    let disconnected = Arc::new(tokio::sync::Notify::new());
    let maint = {
        let lost = disconnected.clone();
        let stop = maint_stop.clone();
        tokio::spawn(async move {
            // Fast tick so a vanished PrimaryRank key is restored within
            // ~0.5 s; the (more expensive) link check keeps its 2 s cadence.
            let mut iv = tokio::time::interval(Duration::from_millis(500));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut misses = 0;
            let mut ticks: u32 = 0;
            let mut errs: u32 = 0;
            loop {
                tokio::select! {
                    _ = iv.tick() => {}
                    _ = stop.notified() => break,
                }
                let c = maint_ctx.clone();
                let check_link = ticks % 4 == 0;
                ticks = ticks.wrapping_add(1);
                let res = tokio::task::spawn_blocking(move || {
                    let platform = sys::platform();
                    let runner = Runner::new(false, false);
                    if check_link && !platform.connected(&runner, &c.net)? {
                        return Ok(false);
                    }
                    // A failed maintain call is logged by the caller and the
                    // loop keeps running; it must never end the maintenance.
                    platform.maintain(&runner, &c)?;
                    Ok::<bool, anyhow::Error>(true)
                })
                .await;
                match res {
                    Ok(Ok(true)) => {
                        errs = 0;
                        if check_link {
                            misses = 0;
                        }
                    }
                    Ok(Ok(false)) => {
                        misses += 1;
                        if misses >= 2 {
                            lost.notify_one();
                            break;
                        }
                    }
                    Ok(Err(e)) => {
                        errs += 1;
                        // First failure and then every ~10 s, not every tick.
                        if errs == 1 || errs % 20 == 0 {
                            log::warn!("설정 유지 점검 실패 ({errs}회째): {e:#}");
                        }
                    }
                    Err(e) => log::warn!("연결 감시 실패: {e}"),

                }
            }
        })
    };
    let result = tokio::select! {
        res = engine::run(device, ecfg, stats.clone()) => res,
        () = wait_for_disconnect(proxy, &bind) => {
            println!("\n폰 프록시 {proxy} 연결 확인에 3회 연속 실패해 터널을 종료합니다.");
            Ok(())
        }

        _ = disconnected.notified() => {
            println!("• {} 연결 해제 감지 → 종료합니다.", net.iface);
            Ok(())
        }
        sig = wait_for_stop(&mut shutdown, stop) => {
            println!("\n{sig} 수신 → 종료합니다.");
            Ok(())
        }
    };
    // Stop the maintenance loop and wait for an in-flight check to finish, so
    // it cannot re-apply a setting right after the teardown below removed it.
    // The wait is bounded: a hung system command must never keep the teardown
    // (and with it the firewall and DNS changes) from running.
    maint_stop.notify_one();
    let mut maint = maint;
    if tokio::time::timeout(Duration::from_secs(5), &mut maint).await.is_err() {
        maint.abort();
        eprintln!("  경고: 설정 유지 점검이 끝나지 않아 기다리지 않고 복구를 진행합니다.");
    }
    // The engine future (and with it the TUN device) is gone at this point;
    // the kill switch is still in place until the next line removes it.
    println!("• 설정 복구");
    guard.run()?;
    println!("  통계: {}", stats.summary());
    result.context("터널 엔진이 중단되었습니다")
}

pub fn down(dry_run: bool, force: bool, verbose: u8) -> Result<()> {
    let plat = sys::platform();
    let r = Runner::new(dry_run, verbose >= 1);
    let path = state_path(plat.as_ref());
    let state = State::load(&path).with_context(|| {
        format!(
            "상태 파일을 읽지 못했습니다. 손상되었다면 내용을 확인하고 직접 지우세요: {}",
            path.display()
        )
    })?;
    let admin = plat.is_admin();

    let Some(state) = state else {
        println!("복구할 상태 파일이 없습니다 ({}). 이미 정리된 상태입니다.", path.display());
        if admin || dry_run {
            for cmd in plat.stateless_cleanup() {
                let _ = r.mutate(&cmd);
            }
        }
        return Ok(());
    };

    if !dry_run && !admin {
        bail!("tb down 은 관리자 권한이 필요합니다. {}", plat.admin_hint());
    }
    if state.pid != std::process::id() && plat.pid_alive(state.pid) && !force {
        bail!(
            "tb up (pid {}) 이 아직 실행 중입니다. 그 터미널에서 Ctrl-C 로 종료하면 자동으로 복구됩니다.\n\
             응답이 없으면 프로세스를 종료(kill {})한 뒤 다시 `tb down` 을 실행하세요. \
             (pid 가 다른 프로그램에 재사용된 경우: `tb down --force`)",
            state.pid,
            state.pid
        );
    }

    println!(
        "• 상태 파일의 변경 사항 {}건 복구 (TUN {}, 인터페이스 {})",
        state.undo.len(),
        state.tun,
        state.iface
    );
    let problems = sys::teardown(plat.as_ref(), &r, &state);
    for cmd in plat.stateless_cleanup() {
        let _ = r.mutate(&cmd);
    }
    if dry_run {
        println!("  [dry-run] 상태 파일 삭제: {}", path.display());
        return Ok(());
    }
    if problems > 0 && !force {
        bail!(
            "복구 중 문제가 {problems}건 있었습니다. 상태 파일을 남겨 두었습니다: {}\n\
             위 경고를 확인한 뒤 다시 실행하세요. 더 복구할 것이 없다면 `tb down --force` 로 상태 파일까지 지웁니다.",
            path.display()
        );
    }
    State::remove(&path)?;
    if problems > 0 {
        println!("복구를 마쳤지만 문제가 {problems}건 있었습니다 (--force 로 상태 파일은 삭제).");
    } else {
        println!("복구 완료.");
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn try_lock(path: &std::path::Path) -> Result<Option<std::fs::File>> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;

    let lock = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .custom_flags(libc::O_NOFOLLOW)
        .mode(0o600)
        .open(path.with_extension("lock"))?;
    if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(lock));
    }
    let error = std::io::Error::last_os_error();
    if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
        return Ok(None);
    }
    Err(error.into())
}

#[cfg(target_os = "macos")]
pub fn stop() -> Result<()> {
    stop_with(&crate::stop::RealProcs, crate::stop::TERM_WAIT, crate::stop::KILL_WAIT)
}

/// Run the stop, then prove the result: our firewall anchor must be empty
/// (flushed when it is not) and no state file may remain.
#[cfg(target_os = "macos")]
fn stop_with(procs: &dyn crate::stop::Procs, term_wait: Duration, kill_wait: Duration) -> Result<()> {
    stop_inner(procs, term_wait, kill_wait)?;
    let platform = sys::platform();
    let r = Runner::new(false, false);
    // Only when no tunnel is left may the anchor be flushed unconditionally.
    for cmd in platform.stateless_cleanup() {
        let _ = r.mutate(&cmd);
    }
    let rules = sys::macos::leftover_pf_rules(&r);
    let state_left = std::fs::symlink_metadata(platform.state_path()).is_ok();
    match (rules, state_left) {
        (Some(0), false) => println!("확인: 터널 프로세스 없음, 상태 파일 없음, 방화벽 규칙 0개."),
        (rules, state_left) => bail!(
            "정리가 끝나지 않았습니다 (상태 파일 {}, 방화벽 규칙 {}). '네트워크 복구'를 누르거나 sudo tb down 을 실행하세요.",
            if state_left { "남음" } else { "없음" },
            rules.map_or("확인 불가".to_string(), |n| format!("{n}개 남음"))
        ),
    }
    Ok(())
}

/// `tb stop`: ends the running tunnel (SIGTERM, then SIGKILL after a bounded
/// wait) and restores the network. When no tunnel process is running any more
/// it restores the network from the state file instead, so the command
/// converges in every case instead of just sending a signal.
#[cfg(target_os = "macos")]
fn stop_inner(
    procs: &dyn crate::stop::Procs,
    term_wait: Duration,
    kill_wait: Duration,
) -> Result<()> {
    use crate::stop::{plan, terminate, tunnel_running, Outcome, Plan};
    use std::os::unix::fs::MetadataExt;

    let platform = sys::platform();
    if !platform.is_admin() {
        bail!("tb stop에는 관리자 권한이 필요합니다.");
    }
    // Signalling is limited to the system instance, not a test state override.
    let path = platform.state_path();
    let meta = match std::fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            println!("결과: 실행 중인 터널이 없습니다.");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        bail!("시스템 상태 파일의 소유권 또는 권한이 올바르지 않습니다.");
    }
    let Some(state) = State::load(&path)? else {
        println!("결과: 실행 중인 터널이 없습니다.");
        return Ok(());
    };
    let lock = try_lock(&path)?;
    let running = tunnel_running(procs, state.pid);
    match plan(running, procs.alive(state.pid), lock.is_none()) {
        Plan::Busy => bail!("다른 tb가 시작하거나 복구하는 중입니다. 잠시 후 다시 시도하세요."),
        Plan::Recover { force } => {
            println!("• 실행 중인 터널이 없습니다. 상태 파일로 네트워크를 복구합니다.");
            down(false, force, 0)?;
            println!("결과: 네트워크를 복구했습니다.");
            return Ok(());
        }
        Plan::Terminate => {}
    }
    println!("• 종료를 요청했습니다 (pid {}). 최대 {}초 기다립니다.", state.pid, term_wait.as_secs());
    let outcome = terminate(procs, state.pid, term_wait, kill_wait)?;
    // A normal exit removes the state file itself. Anything left means the
    // teardown had problems or the process was killed before finishing it.
    let leftover = State::load(&path).ok().flatten().is_some();
    if leftover {
        if outcome == Outcome::Forced {
            println!("• 터널이 응답하지 않아 강제로 종료했습니다. 네트워크를 복구합니다.");
        } else {
            println!("• 종료 중 복구하지 못한 설정이 남아 있어 다시 복구합니다.");
        }
        // Wait for the exiting process to release the lock, then hold it.
        let mut held = None;
        for _ in 0..40 {
            held = try_lock(&path)?;
            if held.is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let _held = held.context("종료한 tb가 잠금을 놓지 않았습니다. 잠시 후 tb down을 실행하세요.")?;
        down(false, false, 0)?;
    }
    match outcome {
        Outcome::Graceful => println!("결과: 정상 종료했습니다."),
        Outcome::Forced => println!("결과: 강제 종료 후 네트워크를 복구했습니다."),
    }
    Ok(())
}

/// Menu bar classification of the recorded state. `running` means the pid in
/// the file is a live `tb` process (a reused pid does not count).
pub fn classify(state: Option<&State>, running: bool) -> &'static str {
    match state {
        None => "off",
        Some(_) if !running => "stale",
        Some(st) if st.tun == "waiting" => "waiting",
        Some(_) => "active",
    }
}

/// Record why the wait phase continues; logs (info) and saves on change only.
fn publish_wait(journal: &mut Journal, last: &mut Option<WaitStatus>, st: WaitStatus) {
    if last.as_ref() == Some(&st) {
        return;
    }
    log::info!("핫스팟 대기: {}", st.describe());
    journal.state.reason = st.reason();
    if let Err(e) = journal.save() {
        log::warn!("대기 이유를 기록하지 못했습니다: {e:#}");
    }
    *last = Some(st);
}

pub fn brief_status(with_reason: bool) -> Result<()> {
    let platform = sys::platform();
    let state = State::load(&state_path(platform.as_ref()))?;
    #[cfg(target_os = "macos")]
    let running = state.as_ref().is_some_and(|s| crate::stop::tunnel_running(&crate::stop::RealProcs, s.pid));
    #[cfg(not(target_os = "macos"))]
    let running = state.as_ref().is_some_and(|s| platform.pid_alive(s.pid));
    let status = classify(state.as_ref(), running);
    println!("{status}");
    // Optional second line (tab separated reason code + arguments) so the
    // first line keeps its meaning for existing callers.
    if with_reason && status == "waiting" {
        if let Some(state) = state.filter(|s| !s.reason.is_empty()) {
            println!("{}", state.reason.join("\t"));
        }
    }
    Ok(())
}

pub fn status(verbose: u8) -> Result<()> {
    let plat = sys::platform();
    let r = Runner::new(false, verbose >= 1);
    let path = state_path(plat.as_ref());

    match plat.detect(&r) {
        Ok(net) => println!("기본 경로     : {}", describe(&net)),
        Err(e) => println!("기본 경로     : 감지 실패 ({e:#})"),
    }

    let state = match State::load(&path) {
        Ok(s) => s,
        Err(e) => {
            println!("상태 파일     : 읽기 실패 ({e:#})");
            None
        }
    };
    match &state {
        None => println!("터널          : 꺼짐 (상태 파일 없음: {})", path.display()),
        Some(st) if st.tun == "waiting" && plat.pid_alive(st.pid) => {
            println!("터널          : {} 핫스팟 대기 중 (pid {})", st.iface, st.pid);
        }
        Some(st) if plat.pid_alive(st.pid) => println!(
            "터널          : 실행 중 (pid {}, {}초 전 시작, TUN {}, 폰 {}, 변경 {}건 기록)",
            st.pid,
            now_secs().saturating_sub(st.started),
            st.tun,
            st.phone,
            st.undo.len()
        ),
        Some(st) => println!(
            "터널          : 비정상 종료 흔적 (pid {} 없음, 복구할 변경 {}건) → `sudo tb down` 으로 복구하세요",
            st.pid,
            st.undo.len()
        ),
    }
    plat.status(&r, state.as_ref())
}

pub async fn probe_cmd(phone: Option<Ipv4Addr>, port: u16, dns: IpAddr, verbose: u8) -> Result<()> {
    let plat = sys::platform();
    let r = Runner::new(false, verbose >= 1);
    let (phone, bind) = match phone {
        Some(p) => {
            // Pin to the hotspot interface when we can tell which one it is.
            let bind = plat.detect(&r).map(|n| bind_for(&n, p)).unwrap_or_default();
            (p, bind)
        }
        None => {
            let net = plat.detect(&r)?;
            println!("감지: {}", describe(&net));
            (net.gateway, bind_for(&net, net.gateway))
        }
    };
    let proxy = SocketAddr::new(phone.into(), port);
    println!("폰 프록시 {proxy} 점검:");
    let mut opts = ProbeOpts::new(proxy, dns);
    opts.bind = bind;
    let report = probe::run(&opts).await?;
    println!(
        "정상: TCP(CONNECT)·UDP(ASSOCIATE) 모두 동작합니다. UDP 릴레이 {}{}",
        report.relay,
        match report.ipv6 {
            Some(true) => ", IPv6 대상 가능",
            Some(false) => ", IPv6 대상 불가",
            None => "",
        }
    );
    Ok(())
}

#[cfg(test)]
mod classify_tests {
    use super::*;

    #[test]
    fn classify_states() {
        let waiting = State { pid: 5, tun: "waiting".into(), ..State::default() };
        let active = State { pid: 5, tun: "utun9".into(), ..State::default() };
        assert_eq!(classify(None, false), "off");
        assert_eq!(classify(Some(&waiting), true), "waiting");
        assert_eq!(classify(Some(&active), true), "active");
        // dead or reused pid: the machine needs recovery, not a stop
        assert_eq!(classify(Some(&waiting), false), "stale");
        assert_eq!(classify(Some(&active), false), "stale");
    }
}
