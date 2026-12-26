//! Tiny stderr logger for the `log` facade (the engine crates log through it).
//!
//! One kind of message is summarised instead of printed line by line: the
//! userspace TCP stack's "segment reached R2 transmissions" warning. A single
//! misbehaving client can trigger it for dozens of sessions per second.
//! Below `-vv` (debug) the first line of a window is printed and the rest are
//! counted; a summary follows when the window ends. `-vv` prints everything.

use std::collections::BTreeSet;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use log::{Level, LevelFilter, Log, Metadata, Record};

const R2_MARKER: &str = "reached R2 transmissions";
const WINDOW: Duration = Duration::from_secs(5);
/// How many distinct source addresses / destination ports a summary lists.
const LIST_MAX: usize = 3;

/// Collects repeated warnings over a fixed window. Pure (time is passed in).
#[derive(Debug, Default)]
pub struct Coalescer {
    window_start: Option<Instant>,
    suppressed: u64,
    sources: BTreeSet<String>,
    dst_ports: BTreeSet<String>,
}

/// Outcome of [`Coalescer::observe`].
#[derive(Debug, PartialEq, Eq)]
pub enum Observed {
    /// Print this message itself (first of a window).
    Print,
    /// Counted into the running summary.
    Suppressed,
}

impl Coalescer {
    /// `msg` looks like `TCP 10.0.0.2:5000 -> 1.2.3.4:443 segment reached ...`.
    pub fn observe(&mut self, now: Instant, msg: &str) -> Observed {
        if self.window_start.is_none_or(|s| now.duration_since(s) >= WINDOW) && self.suppressed == 0 {
            self.window_start = Some(now);
            return Observed::Print;
        }
        if self.window_start.is_none() {
            self.window_start = Some(now);
        }
        self.suppressed += 1;
        let mut it = msg.split_whitespace().skip(1);
        if let (Some(src), Some(_arrow), Some(dst)) = (it.next(), it.next(), it.next()) {
            if let Some((ip, _)) = src.rsplit_once(':') {
                self.sources.insert(ip.to_string());
            }
            if let Some((_, port)) = dst.rsplit_once(':') {
                self.dst_ports.insert(port.to_string());
            }
        }
        Observed::Suppressed
    }

    /// The summary line once the window has ended and something was suppressed.
    pub fn take_summary(&mut self, now: Instant) -> Option<String> {
        let start = self.window_start?;
        if self.suppressed == 0 {
            // Nothing pending: the next event starts a fresh window.
            if now.duration_since(start) >= WINDOW {
                self.window_start = None;
            }
            return None;
        }
        if now.duration_since(start) < WINDOW {
            return None;
        }
        let list = |s: &BTreeSet<String>| s.iter().take(LIST_MAX).cloned().collect::<Vec<_>>().join(", ");
        let line = format!(
            "최근 {}초간 TCP 세션 {}건이 재전송 한도(R2)에 도달해 추가로 닫혔습니다 (출발지 {}{}, 대상 포트 {}{}). \
             클라이언트가 SYN-ACK/FIN 에 응답하지 않는 경우입니다. 자세한 줄은 -vv 에서 볼 수 있습니다.",
            WINDOW.as_secs(),
            self.suppressed,
            list(&self.sources),
            if self.sources.len() > LIST_MAX { " 외" } else { "" },
            list(&self.dst_ports),
            if self.dst_ports.len() > LIST_MAX { " 외" } else { "" },
        );
        *self = Coalescer::default();
        Some(line)
    }
}

struct StderrLogger {
    r2: Mutex<Coalescer>,
}

fn tag(level: Level) -> &'static str {
    match level {
        Level::Error => "오류",
        Level::Warn => "경고",
        Level::Info => "정보",
        Level::Debug => "debug",
        Level::Trace => "trace",
    }
}

impl StderrLogger {
    fn flush_summary(&self) {
        let line = self.r2.lock().ok().and_then(|mut c| c.take_summary(Instant::now()));
        if let Some(line) = line {
            eprintln!("[경고] {line}");
        }
    }
}

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        if record.level() == Level::Warn && log::max_level() < LevelFilter::Debug {
            let msg = record.args().to_string();
            if msg.contains(R2_MARKER) {
                let now = Instant::now();
                let verdict = self.r2.lock().map(|mut c| c.observe(now, &msg));
                if matches!(verdict, Ok(Observed::Suppressed)) {
                    return;
                }
                self.flush_summary();
                eprintln!("[{}] {msg}", tag(record.level()));
                return;
            }
        }
        eprintln!("[{}] {}", tag(record.level()), record.args());
    }

    fn flush(&self) {
        self.flush_summary();
    }
}

static LOGGER: StderrLogger = StderrLogger { r2: Mutex::new(Coalescer { window_start: None, suppressed: 0, sources: BTreeSet::new(), dst_ports: BTreeSet::new() }) };

/// `verbosity`: 0 = warnings, 1 = info, 2 = debug, 3+ = trace.
pub fn init(verbosity: u8) {
    let level = match verbosity {
        0 => LevelFilter::Warn,
        1 => LevelFilter::Info,
        2 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    };
    // Ignore the error when a logger is already installed (tests).
    if log::set_logger(&LOGGER).is_ok() {
        // The summary of a burst must appear even when no further event arrives.
        let _ = std::thread::Builder::new().name("log-summary".into()).spawn(|| loop {
            std::thread::sleep(Duration::from_secs(1));
            LOGGER.flush_summary();
        });
    }
    log::set_max_level(level);
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "TCP 172.20.10.3:62627 -> 185.34.3.75:443 segment reached R2 transmissions, closing session";

    #[test]
    fn first_line_prints_rest_are_summarised() {
        let mut c = Coalescer::default();
        let t0 = Instant::now();
        assert_eq!(c.observe(t0, LINE), Observed::Print);
        for i in 0..40 {
            let l = format!("TCP 172.20.10.3:{} -> 1.2.3.{}:443 segment reached R2 transmissions, closing session", 50000 + i, i);
            assert_eq!(c.observe(t0 + Duration::from_millis(i), &l), Observed::Suppressed);
        }
        assert!(c.take_summary(t0 + Duration::from_secs(1)).is_none(), "window still open");
        let s = c.take_summary(t0 + WINDOW).expect("summary after window");
        assert!(s.contains("40건"), "{s}");
        assert!(s.contains("172.20.10.3") && s.contains("443"), "{s}");
        // after the summary a new burst prints its first line again
        assert_eq!(c.observe(t0 + WINDOW, LINE), Observed::Print);
    }

    #[test]
    fn quiet_window_resets_without_summary() {
        let mut c = Coalescer::default();
        let t0 = Instant::now();
        assert_eq!(c.observe(t0, LINE), Observed::Print);
        assert!(c.take_summary(t0 + WINDOW).is_none());
        assert_eq!(c.observe(t0 + WINDOW * 2, LINE), Observed::Print);
    }
}
