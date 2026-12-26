//! `tb` command line.

use std::net::{IpAddr, Ipv4Addr};
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use tb::tunnel::{self, UpOpts};

#[cfg(windows)]
mod gui;

#[derive(Parser)]
#[command(
    name = "tb",
    version,
    about = "PC 의 모든 트래픽을 테더링한 폰의 SOCKS5 프록시로 보내는 TUN 터널",
    long_about = "PC 의 모든 인터넷 트래픽(다른 VPN 클라이언트의 암호화된 바깥 패킷 포함)을 \
                  테더링한 폰에서 실행 중인 SOCKS5 프록시로 보냅니다.\n\
                  TUN 가상 인터페이스를 시스템 기본 경로로 만들기 때문에 관리자 권한이 필요합니다."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Wi-Fi 외부 통신을 먼저 차단하고 폰 핫스팟 연결 시 자동 시작
    #[cfg(windows)]
    Wait {
        #[arg(long, hide = true)]
        elevated: bool,
        /// 프록시 TCP 포트 (폰 앱에 표시된 값)
        #[arg(long, default_value_t = tb::guictl::DEFAULT_PORT, value_parser = tb::guictl::parse_port)]
        port: u16,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    GuiStart {
        #[arg(long, value_parser = tb::guictl::parse_port)]
        port: Option<u16>,
    },
    #[cfg(windows)]
    #[command(hide = true)]
    GuiWorker {
        #[arg(long, default_value_t = tb::guictl::DEFAULT_PORT, value_parser = tb::guictl::parse_port)]
        port: u16,
    },
    /// GUI 의 '복구' 단계: 남은 tb 를 종료하고 `tb down` 과 같은 복구 수행 (관리자 권한)
    #[cfg(windows)]
    #[command(hide = true)]
    GuiRecover,
    /// GUI 의 정리 확인: 상태 파일, 방화벽 규칙, 터널 경로가 남았는지 점검
    #[cfg(windows)]
    #[command(hide = true)]
    GuiVerify,
     /// 터널을 올리고 연결 해제 또는 Ctrl-C 까지 실행 (sudo / 관리자 권한 필요)
    Up {
        /// [macOS] 지정한 인터페이스에 방화벽을 먼저 적용하고 핫스팟 대기 (예: en0)
        #[arg(long, value_name = "IFACE", conflicts_with = "no_killswitch")]
        wait: Option<String>,
        /// 폰(프록시) IPv4 주소. 생략하면 현재 기본 게이트웨이
        #[arg(long, value_name = "IP")]
        phone: Option<Ipv4Addr>,
        /// 프록시 TCP 포트
        #[arg(long, default_value_t = 1080)]
        port: u16,
        /// 터널 동안 쓸 시스템 DNS 서버 (쉼표로 구분)
        #[arg(long, value_name = "IP[,IP]", value_delimiter = ',', default_value = "1.1.1.1,1.0.0.1")]
        dns: Vec<IpAddr>,
        /// 킬 스위치(핫스팟 인터페이스로 직접 나가는 트래픽 차단)를 쓰지 않음
        #[arg(long)]
        no_killswitch: bool,
        /// [실험, macOS] 물리 인터페이스에 묶인 트래픽(일부 VPN 의 바깥 패킷)을 차단 대신 터널로 돌림
        #[arg(long)]
        capture_scoped: bool,
        /// [실험, macOS] default 경로 자체를 터널로 교체 (wg-quick/OpenVPN 이 서버 경로를 터널 쪽에 고정하도록)
        #[arg(long)]
        takeover_default: bool,
        /// [실험, macOS] 터널을 시스템 기본 네트워크 서비스로 등록 (나중에 켜는 VPN 앱이 바깥 소켓을 터널에 묶도록)
        #[arg(long)]
        primary_service: bool,
        /// [실험, macOS] --primary-service 의 PrimaryRank=Never 를 VPN 이 꺼져 있어도 항상 유지 (기본: VPN 연결 중일 때만)
        #[arg(long, requires = "primary_service")]
        primary_always: bool,
        /// TUN MTU
        #[arg(long, default_value_t = 1500)]
        mtu: u16,
        /// UDP 흐름(=UDP ASSOCIATE) 유휴 종료 시간(초)
        #[arg(long, value_name = "SECS", default_value_t = 300)]
        udp_timeout: u64,
        /// 아무것도 바꾸지 않고 실행할 시스템 명령만 출력 (권한 불필요)
        #[arg(long)]
        dry_run: bool,
        /// 자세한 출력 (-v 명령 표시, -vv 흐름별 로그, -vvv 패킷 수준)
        #[arg(short, long, action = clap::ArgAction::Count)]
        verbose: u8,
        /// [macOS, 메뉴바 앱용] 새 세션으로 분리해 부모 셸/터미널이 끝나도 계속 실행
        #[cfg(target_os = "macos")]
        #[arg(long, hide = true)]
        detach: bool,
    },
    /// 비정상 종료 뒤 상태 파일을 보고 경로/DNS/방화벽을 복구
    Down {
        /// 실행할 명령만 출력
        #[arg(long)]
        dry_run: bool,
        /// 상태 파일의 pid 가 살아 있어도 진행하고, 복구 실패가 있어도 상태 파일을 지움
        #[arg(long)]
        force: bool,
        #[arg(short, long, action = clap::ArgAction::Count)]
        verbose: u8,
    },
    /// 폰 프록시 점검만 수행 (권한 불필요, 아무것도 바꾸지 않음)
    Probe {
        /// 폰(프록시) IPv4 주소. 생략하면 현재 기본 게이트웨이
        #[arg(long, value_name = "IP")]
        phone: Option<Ipv4Addr>,
        #[arg(long, default_value_t = 1080)]
        port: u16,
        /// UDP 점검에 쓸 DNS 서버
        #[arg(long, value_name = "IP", default_value = "1.1.1.1")]
        dns: IpAddr,
        #[arg(short, long, action = clap::ArgAction::Count)]
        verbose: u8,
    },
    /// 실행 중인 터널에 정상 종료 신호 전송 (macOS)
    #[cfg(target_os = "macos")]
    Stop,
    /// 감지된 게이트웨이/인터페이스와 터널 상태 표시
    Status {
        /// off, waiting, active, stale 중 하나를 출력
        #[arg(long)]
        brief: bool,
        /// --brief 와 함께: 대기 중이면 둘째 줄에 이유(탭 구분)를 출력
        #[arg(long, requires = "brief")]
        reason: bool,
        #[arg(short, long, action = clap::ArgAction::Count)]
        verbose: u8,
    },
}

fn runtime() -> anyhow::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| anyhow::anyhow!("비동기 런타임을 시작할 수 없습니다: {e}"))
}

fn run(cli: Cli) -> anyhow::Result<()> {
    #[cfg(windows)]
    let wait_wifi = matches!(cli.command, Command::Wait { .. } | Command::GuiWorker { .. });
    #[cfg(not(windows))]
    let wait_wifi = false;
    #[cfg(windows)]
    let wait_port = match &cli.command {
        Command::Wait { port, .. } | Command::GuiWorker { port } => *port,
        _ => tb::guictl::DEFAULT_PORT,
    };
    #[cfg(not(windows))]
    let wait_port = tb::guictl::DEFAULT_PORT;

    #[cfg(windows)]
    if let Command::GuiStart { port } = &cli.command {
        return gui::launch(true, *port);
    }
    #[cfg(windows)]
    if matches!(cli.command, Command::GuiRecover) {
        return gui::recover();
    }
    #[cfg(windows)]
    if matches!(cli.command, Command::GuiVerify) {
        return gui::verify();
    }
    #[cfg(windows)]
    let stop = matches!(cli.command, Command::GuiWorker { .. }).then(gui::stop_on_stdin_close).transpose()?;
    #[cfg(not(windows))]
    let stop: Option<std::sync::Arc<tokio::sync::Notify>> = None;

    #[cfg(windows)]
    if let Command::Wait { elevated: false, port } = &cli.command {
        use tb::sys::Platform;
        if !tb::sys::windows::Windows.is_admin() {
            // `port` is a validated u16, so formatting it into the script is safe.
            let script = format!(
                "Start-Process -FilePath $env:TB_EXE -ArgumentList 'wait','--elevated','--port','{port}' -Verb RunAs -ErrorAction Stop"
            );
            let status = std::process::Command::new("powershell")
                .env("TB_EXE", std::env::current_exe()?)
                .args(["-NoProfile", "-Command", &script])
                .status()?;
            anyhow::ensure!(status.success(), "관리자 권한으로 시작하지 못했습니다.");
            return Ok(());
        }
    }
    // Reuse the CLI defaults for a bare launch.
    let command = if wait_wifi { Cli::parse_from(tb::guictl::up_args(wait_port)).command } else { cli.command };
    match command {
        #[cfg(windows)]
        Command::Wait { .. } | Command::GuiStart { .. } | Command::GuiWorker { .. } | Command::GuiRecover | Command::GuiVerify => unreachable!(),
        Command::Up {
            wait,
            phone,
            port,
            dns,
            no_killswitch,
            capture_scoped,
            takeover_default,
            primary_service,
            primary_always,
            mtu,
            udp_timeout,
            dry_run,
            verbose,
            #[cfg(target_os = "macos")]
            detach,
        } => {
            // A new session keeps the tunnel from receiving the SIGHUP of a
            // closing shell / terminal that started it in the background.
            #[cfg(target_os = "macos")]
            if detach {
                // SAFETY: setsid has no memory-safety preconditions; failure
                // (already a session leader) is harmless.
                unsafe { libc::setsid() };
            }
            tb::logger::init(verbose);
            let opts = UpOpts {
                wait_wifi,
                wait,
                phone,
                port,
                dns,
                killswitch: !no_killswitch,
                capture_scoped,
                takeover_default,
                primary_service,
                primary_always,
                mtu,
                udp_timeout,
                dry_run,
                verbose,
            };
            let rt = runtime()?;
            let result = rt.block_on(tunnel::up_with_stop(opts, stop.as_deref()));
            // Do not wait for lingering flow tasks.
            rt.shutdown_background();
            result
        }
        Command::Down { dry_run, force, verbose } => {
            tb::logger::init(verbose);
            tunnel::down(dry_run, force, verbose)
        }
        Command::Probe { phone, port, dns, verbose } => {
            tb::logger::init(verbose);
            runtime()?.block_on(tunnel::probe_cmd(phone, port, dns, verbose))
        }
        #[cfg(target_os = "macos")]
        Command::Stop => tunnel::stop(),
        Command::Status { brief: true, reason, .. } => tunnel::brief_status(reason),
        Command::Status { verbose, .. } => {
            tb::logger::init(verbose);
            tunnel::status(verbose)
        }
    }
}

fn main() -> ExitCode {
    #[cfg(windows)]
    if std::env::args_os().len() == 1 {
        return exit_result(gui::launch(false, None));
    }
    exit_result(run(Cli::parse()))
}

fn exit_result(result: anyhow::Result<()>) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("오류: {e:#}");
            ExitCode::FAILURE
        }
    }
}
