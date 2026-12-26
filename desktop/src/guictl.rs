//! Platform-independent logic behind the Windows GUI (`gui.ps1` / `gui.rs`):
//! port validation, argument construction and crash-recovery planning. It
//! lives outside `cfg(windows)` so that it can be unit tested on any host.

/// Port the phone app listens on unless the user changed it.
pub const DEFAULT_PORT: u16 = 1080;

/// Strict port parser: 1-5 ASCII digits, value 1..=65535. No sign, no
/// whitespace, no other digit scripts. Used as the clap `value_parser` of
/// every GUI-facing `--port`, so a bad value never reaches the tunnel code.
pub fn parse_port(text: &str) -> Result<u16, String> {
    let message = || format!("포트는 1~65535 사이의 숫자여야 합니다: '{text}'");
    if text.is_empty() || text.len() > 5 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(message());
    }
    match text.parse::<u16>() {
        Ok(port) if port != 0 => Ok(port),
        _ => Err(message()),
    }
}

/// Arguments of the bare `tb up` that the GUI worker reuses, with the port
/// as a separate argument (never spliced into a string).
pub fn up_args(port: u16) -> Vec<String> {
    vec!["tb".into(), "up".into(), "--port".into(), port.to_string()]
}

/// Shown by the GUI while the hotspot link is up but the proxy probe keeps
/// failing (wrong port, phone app not started, ...).
pub fn proxy_unreachable_message(port: u16) -> String {
    format!("핫스팟에는 연결됐지만 폰 앱 프록시(포트 {port})에 연결되지 않습니다. 폰 앱의 포트와 같은지 확인하세요.")
}

/// Things `tb gui-verify` reports after a stop. Empty = clean.
pub fn leftovers(state_file: bool, firewall_rule: bool, tun_routes: usize) -> Vec<String> {
    let mut left = Vec::new();
    if state_file {
        left.push("상태 파일(tb.state)이 남아 있습니다".to_string());
    }
    if firewall_rule {
        left.push("방화벽 규칙 tb-killswitch 가 남아 있습니다".to_string());
    }
    if tun_routes > 0 {
        left.push(format!("터널 어댑터(tb0)의 경로 {tun_routes}개가 남아 있습니다"));
    }
    left
}

/// What `tb gui-recover` has to do, given what it found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPlan {
    /// The process in the state file is gone (or is this one): restore.
    Restore,
    /// The pid in the state file now belongs to an unrelated program, so the
    /// tunnel process is gone: restore, but do not touch that program.
    RestoreStalePid,
    /// A live `tb` still owns the state: terminate it first, then restore.
    KillThenRestore,
}

/// `image_matches` means the process with that pid is an executable with the
/// same file name as this one.
pub fn plan_recovery(pid_is_self: bool, pid_alive: bool, image_matches: bool) -> RecoveryPlan {
    match (pid_is_self || !pid_alive, image_matches) {
        (true, _) => RecoveryPlan::Restore,
        (false, true) => RecoveryPlan::KillThenRestore,
        (false, false) => RecoveryPlan::RestoreStalePid,
    }
}

/// Image name of `pid` from `tasklist /FO CSV /NH` output
/// (`"tb.exe","1234","Console","1","12,345 K"`). `None` for the localized
/// "no tasks" message or anything else that is not that row.
pub fn tasklist_image(csv: &str, pid: u32) -> Option<String> {
    csv.lines().find_map(|line| {
        let mut fields = line.trim().strip_prefix('"')?.strip_suffix('"')?.split("\",\"");
        let name = fields.next()?;
        (fields.next()?.parse::<u32>().ok()? == pid).then(|| name.to_string())
    })
}

/// Does `image` (from tasklist) name the same program as `exe_name`?
pub fn same_image(image: &str, exe_name: &str) -> bool {
    !image.is_empty() && image.eq_ignore_ascii_case(exe_name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_accepts_only_plain_decimal_in_range() {
        assert_eq!(parse_port("1080"), Ok(1080));
        assert_eq!(parse_port("1"), Ok(1));
        assert_eq!(parse_port("65535"), Ok(65535));
        assert_eq!(parse_port("01080"), Ok(1080));
        for bad in ["", "0", "00000", "65536", "99999", "100000", "-1", "+1080", " 1080", "1080 ", "10 80",
                    "1e3", "0x50", "１０８０", "abc", "1080;calc", "1.5", "٣٣"] {
            assert!(parse_port(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn worker_args_carry_the_port_as_its_own_argument() {
        assert_eq!(up_args(1080), ["tb", "up", "--port", "1080"]);
        assert_eq!(up_args(65535).last().unwrap(), "65535");
    }

    #[test]
    fn messages_and_leftovers() {
        assert!(proxy_unreachable_message(2080).contains("포트 2080"));
        assert!(leftovers(false, false, 0).is_empty());
        assert_eq!(leftovers(true, true, 2).len(), 3);
        assert!(leftovers(false, false, 3)[0].contains('3'));
    }

    #[test]
    fn recovery_plan() {
        use RecoveryPlan::*;
        assert_eq!(plan_recovery(false, false, false), Restore);
        assert_eq!(plan_recovery(true, true, true), Restore);
        assert_eq!(plan_recovery(false, true, true), KillThenRestore);
        assert_eq!(plan_recovery(false, true, false), RestoreStalePid);
    }

    #[test]
    fn tasklist_rows() {
        let row = "\"tb.exe\",\"1234\",\"Console\",\"1\",\"12,345 K\"\r\n";
        assert_eq!(tasklist_image(row, 1234).as_deref(), Some("tb.exe"));
        assert_eq!(tasklist_image(row, 99), None);
        assert_eq!(tasklist_image("INFO: No tasks are running which match the specified criteria.", 1234), None);
        assert_eq!(tasklist_image("정보: 지정된 조건에 맞는 실행 중인 작업이 없습니다.", 1234), None);
        assert_eq!(tasklist_image("", 1), None);
        assert!(same_image("TB.EXE", "tb.exe"));
        assert!(!same_image("notepad.exe", "tb.exe"));
        assert!(!same_image("", ""));
    }
}
