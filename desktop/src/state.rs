//! Crash-recovery state file.
//!
//! A small line-oriented text file that records which system settings `tb up`
//! changed, as a list of typed undo operations. `tb down` replays them (newest
//! first) after a crash or `kill -9`.
//!
//! The file never contains commands, only operation names and arguments; the
//! platform module turns them into fixed commands after validating every
//! argument, so a tampered file cannot make `tb down` run something arbitrary.
//!
//! Format (tab separated, one record per line):
//! ```text
//! tb-state	1
//! pid	4242
//! tun	utun9
//! iface	en0
//! phone	172.20.10.1
//! started	1766600000
//! undo	route-del	inet	0.0.0.0/1	utun9
//! ```

use std::fmt;
use std::path::Path;

use anyhow::{bail, Context, Result};

const MAGIC: &str = "tb-state";
const FORMAT_VERSION: &str = "1";

/// One reversible change. `kind` selects the undo recipe in the platform
/// module; `args` are its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UndoOp {
    pub kind: String,
    pub args: Vec<String>,
}

impl UndoOp {
    pub fn new(kind: &str, args: &[&str]) -> Self {
        Self {
            kind: kind.to_string(),
            args: args.iter().map(|s| s.to_string()).collect(),
        }
    }
}

impl fmt::Display for UndoOp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.kind)?;
        for a in &self.args {
            write!(f, " {a}")?;
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct State {
    pub pid: u32,
    pub tun: String,
    pub iface: String,
    pub phone: String,
    /// Unix time the tunnel was started.
    pub started: u64,
    /// Why the wait phase has not finished yet: a code followed by arguments
    /// (see `waitstate`). Empty when unknown or not waiting.
    pub reason: Vec<String>,
    pub undo: Vec<UndoOp>,
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c => out.push(c),
        }
    }
    out
}

fn unescape(s: &str) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('\\') => out.push('\\'),
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some('r') => out.push('\r'),
            other => bail!("잘못된 이스케이프: \\{}", other.map(String::from).unwrap_or_default()),
        }
    }
    Ok(out)
}

impl State {
    pub fn serialize(&self) -> String {
        let mut s = String::new();
        let mut line = |fields: &[&str]| {
            let escaped: Vec<String> = fields.iter().map(|f| escape(f)).collect();
            s.push_str(&escaped.join("\t"));
            s.push('\n');
        };
        line(&[MAGIC, FORMAT_VERSION]);
        line(&["pid", &self.pid.to_string()]);
        line(&["tun", &self.tun]);
        line(&["iface", &self.iface]);
        line(&["phone", &self.phone]);
        line(&["started", &self.started.to_string()]);
        if !self.reason.is_empty() {
            let mut fields: Vec<&str> = vec!["reason"];
            fields.extend(self.reason.iter().map(String::as_str));
            line(&fields);
        }
        for op in &self.undo {
            let mut fields: Vec<&str> = vec!["undo", &op.kind];
            fields.extend(op.args.iter().map(String::as_str));
            line(&fields);
        }
        s
    }

    pub fn parse(text: &str) -> Result<State> {
        let mut lines = text.lines();
        let header = lines.next().unwrap_or_default();
        let mut h = header.split('\t');
        if h.next() != Some(MAGIC) {
            bail!("tb 상태 파일이 아닙니다.");
        }
        match h.next() {
            Some(FORMAT_VERSION) => {}
            other => bail!("지원하지 않는 상태 파일 버전: {}", other.unwrap_or("?")),
        }
        let mut st = State::default();
        for (no, raw) in lines.enumerate() {
            if raw.is_empty() {
                continue;
            }
            let fields = raw
                .split('\t')
                .map(unescape)
                .collect::<Result<Vec<_>>>()
                .with_context(|| format!("상태 파일 {}번째 줄", no + 2))?;
            let value = || fields.get(1).cloned().unwrap_or_default();
            match fields[0].as_str() {
                "pid" => st.pid = value().parse().context("상태 파일의 pid 값이 잘못되었습니다")?,
                "tun" => st.tun = value(),
                "iface" => st.iface = value(),
                "phone" => st.phone = value(),
                "started" => st.started = value().parse().unwrap_or(0),
                "reason" => st.reason = fields[1..].to_vec(),
                "undo" => {
                    if fields.len() < 2 || fields[1].is_empty() {
                        bail!("상태 파일 {}번째 줄: undo 항목에 종류가 없습니다.", no + 2);
                    }
                    st.undo.push(UndoOp {
                        kind: fields[1].clone(),
                        args: fields[2..].to_vec(),
                    });
                }
                // Unknown keys from a newer version are ignored.
                _ => {}
            }
        }
        Ok(st)
    }

    /// `Ok(None)` when there is no state file.
    pub fn load(path: &Path) -> Result<Option<State>> {
        match std::fs::read_to_string(path) {
            Ok(text) => State::parse(&text)
                .with_context(|| format!("상태 파일을 해석할 수 없습니다: {}", path.display()))
                .map(Some),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e).with_context(|| format!("상태 파일을 읽을 수 없습니다: {}", path.display())),
        }
    }

    /// Write atomically (temp file + rename) so a crash never leaves a
    /// half-written file.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).ok();
        }
        let tmp = path.with_extension("state.tmp");
        std::fs::write(&tmp, self.serialize())?;
        // Do not depend on the caller's umask: `tb stop` refuses a state file
        // that is group/world writable, and other users read it for status.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
        }
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Removing a missing file is not an error (idempotent `down`).
    pub fn remove(path: &Path) -> Result<()> {
        match std::fs::remove_file(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e).with_context(|| format!("상태 파일을 지울 수 없습니다: {}", path.display())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> State {
        State {
            pid: 4242,
            tun: "utun9".into(),
            iface: "en0".into(),
            phone: "172.20.10.1".into(),
            started: 1_766_600_000,
            reason: Vec::new(),
            undo: vec![
                UndoOp::new("route-del", &["inet", "0.0.0.0/1", "utun9"]),
                UndoOp::new("dns-restore", &["Belkin USB-C LAN", "1.1.1.1", "1.0.0.1"]),
                UndoOp::new("dns-restore", &["Wi-Fi"]),
                UndoOp::new("pf-release", &["12602727395847466583"]),
                UndoOp::new("weird", &["tab\there", "back\\slash", "new\nline", ""]),
            ],
        }
    }

    #[test]
    fn round_trip() {
        let st = sample();
        let text = st.serialize();
        assert!(text.starts_with("tb-state\t1\n"));
        assert_eq!(State::parse(&text).unwrap(), st);
    }

    #[test]
    fn every_record_is_one_line() {
        let text = sample().serialize();
        assert_eq!(text.lines().count(), 6 + 5);
    }

    #[test]
    fn rejects_foreign_files() {
        assert!(State::parse("").is_err());
        assert!(State::parse("hello world\n").is_err());
        assert!(State::parse("tb-state\t99\n").is_err());
        assert!(State::parse("tb-state\t1\npid\tabc\n").is_err());
        assert!(State::parse("tb-state\t1\nundo\n").is_err());
        assert!(State::parse("tb-state\t1\nundo\tx\tbad\\q\n").is_err());
    }

    #[test]
    fn unknown_keys_are_ignored() {
        let st = State::parse("tb-state\t1\npid\t7\nfuture\tthing\n").unwrap();
        assert_eq!(st.pid, 7);
        assert!(st.undo.is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn saved_file_mode_ignores_umask() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("tb-state-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tb.state");
        // Pre-existing temp file with loose permissions must not leak through.
        std::fs::write(dir.join("tb.state.tmp"), "x").unwrap();
        std::fs::set_permissions(dir.join("tb.state.tmp"), std::fs::Permissions::from_mode(0o666)).unwrap();
        sample().save(&path).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o644);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reason_round_trips_and_old_files_still_parse() {
        let mut st = sample();
        st.tun = "waiting".into();
        st.reason = vec!["proxy".into(), "172.20.10.1".into(), "1080".into(), "a\tb".into()];
        assert_eq!(State::parse(&st.serialize()).unwrap(), st);
        // Files written before the field existed have no reason.
        let old = State::parse("tb-state\t1\npid\t7\ntun\twaiting\n").unwrap();
        assert!(old.reason.is_empty());
        // A bare `reason` line is tolerated.
        assert!(State::parse("tb-state\t1\nreason\n").unwrap().reason.is_empty());
    }

    #[test]
    fn save_load_remove() {
        let dir = std::env::temp_dir().join(format!("tb-state-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("tb.state");
        assert!(State::load(&path).unwrap().is_none());
        let st = sample();
        st.save(&path).unwrap();
        assert_eq!(State::load(&path).unwrap().unwrap(), st);
        State::remove(&path).unwrap();
        State::remove(&path).unwrap(); // idempotent
        assert!(State::load(&path).unwrap().is_none());
        std::fs::remove_dir_all(&dir).ok();
    }
}
