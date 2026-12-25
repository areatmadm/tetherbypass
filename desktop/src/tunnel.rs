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

#[derive(Debug, Clone)]
pub struct UpOpts {
    pub wait_wifi: bool,
    pub phone: Option<Ipv4Addr>,
    pub port: u16,
    pub dns: Vec<IpAddr>,
    pub killswitch: bool,
    pub capture_scoped: bool,
    pub takeover_default: bool,
    pub primary_service: bool,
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
    loop {
        let candidates = tokio::task::spawn_blocking(sys::windows::wifi_candidates).await??;
        if saw_hotspot && candidates.is_empty() {
            println!("Wi-Fi 연결이 끊겨 대기를 종료합니다.");
            return Ok(None);
        }
        for net in candidates {
            saw_hotspot = true;
            let proxy = SocketAddr::new(net.gateway.into(), o.port);
            let mut opts = ProbeOpts::new(proxy, o.dns[0]);
            opts.bind = bind_for(&net, net.gateway);
            if let Ok(report) = probe::run(&opts).await {
                return Ok(Some((net, report.ipv6.unwrap_or(true))));
            }
        }
        tokio::time::sleep(Duration::from_millis(750)).await;
    }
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
    match State::load(&path) {
        Ok(None) => {}
        Ok(Some(old)) => {
            if old.pid != std::process::id() && plat.pid_alive(old.pid) {
                bail!(
                    "tb up 이 이미 실행 중입니다 (pid {}). 먼저 그쪽을 Ctrl-C 로 종료하세요.\n\
                     실행 중이 아닌데 이 메시지가 나오면 `tb down --force` 로 정리하세요.",
                    old.pid
                );
            }
            println!("• 이전 실행이 남긴 설정 발견 (pid {}, 비정상 종료) → 먼저 복구", old.pid);
            sys::teardown(plat.as_ref(), &r, &old);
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
        tun: DRY_RUN_TUN.to_string(),
        iface: "Wi-Fi".into(),
        phone: "waiting".into(),
        started: now_secs(),
        undo: Vec::new(),
    };
    let mut guard = Teardown {
        plat,
        runner: r,
        journal: Journal::new(path, state, !o.dry_run),
        armed: false,
    };
    let (net, checked) = if o.wait_wifi {
        #[cfg(windows)]
        {
            guard.armed = true;
            sys::windows::arm_wifi(&r, &mut guard.journal)?;
            println!("Wi-Fi 외부 통신 차단 중. 폰 핫스팟에 연결하세요. 취소는 Ctrl-C.");
            tokio::select! {
                result = wait_wifi(&o) => {
                    let Some((net, ipv6)) = result? else { return guard.run() };
                    (net, Some(ipv6))
                }
                _ = wait_for_stop(&mut shutdown, stop) => return guard.run(),
            }
        }
        #[cfg(not(windows))]
        bail!("Wi-Fi 대기는 Windows 전용입니다.")
    } else {
        (guard.plat.detect(&r)?, None)
    };
    let phone = o.phone.unwrap_or(net.gateway);
    let proxy = SocketAddr::new(phone.into(), o.port);
    println!("  {}", describe(&net));
    println!("  폰 프록시 {proxy} (SOCKS5)");

    if phone.is_loopback() && !o.dry_run {
        // A proxy on this machine would send its own upstream traffic back
        // into the tunnel. (Allowed in dry runs so the test server can be used.)
        bail!("루프백 주소({phone})는 프록시로 쓸 수 없습니다: 프록시 자신의 트래픽이 터널로 되돌아옵니다.");
    }

    let bind = bind_for(&net, phone);
    let ipv6_ok = if let Some(ipv6) = checked {
        ipv6
    } else {
        let mut popts = ProbeOpts::new(proxy, o.dns[0]);
        popts.bind = bind.clone();
        match probe::run(&popts).await {
            Ok(rep) => rep.ipv6.unwrap_or(true),
            Err(e) if o.dry_run => {
                println!("  경고: 프록시 점검 실패 (dry-run 이라 계속 진행합니다)");
                for line in format!("{e:#}").lines() {
                    println!("    {line}");
                }
                true
            }
            Err(e) => return Err(e),
        }
    };

    let (device, tun_name) = if o.dry_run {
        println!("• TUN 장치 생성");
        println!("  [dry-run] TUN 장치 생성 (명령 없이 OS API 사용, MTU {}): {DRY_RUN_TUN}", o.mtu);
        (None, DRY_RUN_TUN.to_string())
    } else {
        let (dev, name) = create_tun(o.mtu, &o.dns)?;
        println!("• TUN 장치 생성: {name} (MTU {})", o.mtu);
        (Some(dev), name)
    };

    guard.journal.state.tun = tun_name.clone();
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
    let maint = {
        let stop = maint_stop.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(2));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = iv.tick() => {}
                    _ = stop.notified() => break,
                }
                let c = maint_ctx.clone();
                let res = tokio::task::spawn_blocking(move || {
                    sys::platform().maintain(&Runner::new(false, false), &c)
                })
                .await;
                if let Ok(Err(e)) = res {
                    log::warn!("설정 유지 점검 실패: {e:#}");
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
        sig = wait_for_stop(&mut shutdown, stop) => {
            println!("\n{sig} 수신 → 종료합니다.");
            Ok(())
        }
    };
    // Stop the maintenance loop and wait for an in-flight check to finish, so
    // it cannot re-apply a setting right after the teardown below removed it.
    maint_stop.notify_one();
    let _ = maint.await;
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
        Some(st) if st.phone == "waiting" && plat.pid_alive(st.pid) => {
            println!("터널          : Wi-Fi 핫스팟 대기 중 (pid {})", st.pid);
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
