//! Windows launcher and lifetime control for the WinForms frontend.

use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Notify;

pub fn launch(start: bool, port: Option<u16>) -> Result<()> {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut command = Command::new("powershell.exe");
    if let Some(port) = port {
        // Port chosen in the non-elevated window; gui.ps1 validates it again.
        command.env("TB_GUI_PORT", port.to_string());
    }
    let mut gui = command
        .args(["-NoProfile", "-STA", "-Command", "& ([scriptblock]::Create($env:TB_GUI_SCRIPT))"])
        .env("TB_GUI_SCRIPT", include_str!("gui.ps1"))
        .env("TB_GUI_EXE", std::env::current_exe()?)
        .env("TB_GUI_START", if start { "1" } else { "0" })
        .stdin(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()?;
    let mut icon_input = gui.stdin.take().expect("piped GUI stdin");
    icon_input.write_all(include_bytes!("../assets/TetherBypass.ico"))?;
    Ok(())
}

pub fn stop_on_stdin_close() -> Result<Arc<Notify>> {
    let stop = Arc::new(Notify::new());
    let worker_stop = stop.clone();
    // A dedicated thread avoids holding up the Tokio runtime when the tunnel
    // exits first (e.g. the phone disconnects while the GUI stays open).
    std::thread::Builder::new().name("tb-gui-stop".into()).spawn(move || {
        let _ = std::io::stdin().read(&mut [0]);
        worker_stop.notify_one();
    })?;
    Ok(stop)
}

/// `tb gui-recover`: make sure no tunnel process is left and undo everything
/// recorded in the state file (same restoration as `tb down`). Called by the
/// GUI after a stop that did not converge, after a worker crash, and by the
/// "복구" button. Needs administrator rights, like `tb down`.
pub fn recover() -> Result<()> {
    use anyhow::{bail, Context};
    use tb::guictl::{plan_recovery, same_image, tasklist_image, RecoveryPlan};
    use tb::state::State;
    use tb::sys::{self, Platform};

    tb::logger::init(0);
    let plat = sys::platform();
    if !plat.is_admin() {
        bail!("복구에는 관리자 권한이 필요합니다. {}", plat.admin_hint());
    }
    let mut force = false;
    if let Some(state) = State::load(&plat.state_path())? {
        let me = std::process::id();
        let alive = state.pid != me && plat.pid_alive(state.pid);
        let exe_name = std::env::current_exe()?
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let image = if alive {
            let out = Command::new("tasklist")
                .args(["/FI", &format!("PID eq {}", state.pid), "/NH", "/FO", "CSV"])
                .output()
                .context("tasklist 를 실행할 수 없습니다")?;
            tasklist_image(&String::from_utf8_lossy(&out.stdout), state.pid)
        } else {
            None
        };
        let matches = image.as_deref().is_some_and(|i| same_image(i, &exe_name));
        match plan_recovery(state.pid == me, alive, matches) {
            RecoveryPlan::Restore => {}
            RecoveryPlan::RestoreStalePid => {
                println!("상태 파일의 pid {} 는 다른 프로그램이 쓰고 있어 종료하지 않고 복구만 합니다.", state.pid);
                force = true;
            }
            RecoveryPlan::KillThenRestore => {
                println!("응답 없는 터널 프로세스(pid {})를 종료합니다.", state.pid);
                let status = Command::new("taskkill")
                    .args(["/PID", &state.pid.to_string(), "/F"])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status()
                    .context("taskkill 을 실행할 수 없습니다")?;
                for _ in 0..50 {
                    if !plat.pid_alive(state.pid) {
                        break;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                if plat.pid_alive(state.pid) {
                    bail!("pid {} 를 종료하지 못했습니다 (taskkill 종료 코드 {:?}).", state.pid, status.code());
                }
            }
        }
    }
    tb::tunnel::down(false, force, 0)
}

/// `tb gui-verify`: after a stop, report what is still left of the tunnel.
/// Exit status 0 only when nothing is left.
pub fn verify() -> Result<()> {
    use tb::state::State;
    use tb::sys::{self, windows::{FW_RULE, TUN_NAME}, Platform};

    let plat = sys::platform();
    // An unreadable state file counts as "present".
    let state_file = !matches!(State::load(&plat.state_path()), Ok(None));
    let firewall_rule = match Command::new("netsh")
        .args(["advfirewall", "firewall", "show", "rule", &format!("name={FW_RULE}")])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
    {
        Ok(status) => status.success(),
        Err(e) => {
            eprintln!("경고: 방화벽 규칙을 확인하지 못했습니다: {e}");
            false
        }
    };
    let routes = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command",
            &format!("@(Get-NetRoute -InterfaceAlias '{TUN_NAME}' -ErrorAction SilentlyContinue).Count")])
        .output();
    let tun_routes = match routes {
        Ok(out) => String::from_utf8_lossy(&out.stdout).trim().parse::<usize>().unwrap_or_else(|_| {
            eprintln!("경고: 터널 경로를 확인하지 못했습니다.");
            0
        }),
        Err(e) => {
            eprintln!("경고: 터널 경로를 확인하지 못했습니다: {e}");
            0
        }
    };
    let left = tb::guictl::leftovers(state_file, firewall_rule, tun_routes);
    if left.is_empty() {
        println!("확인 완료: 남은 설정이 없습니다.");
        return Ok(());
    }
    for item in &left {
        println!("남은 항목: {item}");
    }
    anyhow::bail!("정리되지 않은 항목이 {}건 있습니다.", left.len())
}
