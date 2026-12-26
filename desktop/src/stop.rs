//! Stopping a running `tb up` on macOS so that the request always converges:
//! SIGTERM first, a bounded wait, then SIGKILL of the verified process. The
//! decision logic works on a small [`Procs`] trait so it can be tested with
//! fakes and with harmless dummy processes.

use std::io;
use std::time::{Duration, Instant};

use anyhow::{bail, Result};

/// How long a graceful shutdown (teardown of routes, DNS, firewall) may take.
pub const TERM_WAIT: Duration = Duration::from_secs(10);
/// How long to wait for the kernel to reap a SIGKILLed process.
pub const KILL_WAIT: Duration = Duration::from_secs(3);

const POLL: Duration = Duration::from_millis(50);

/// Process operations needed to stop a tunnel.
pub trait Procs {
    /// Does a process with this pid exist?
    fn alive(&self, pid: u32) -> bool;
    /// Is it really a `tb` executable (guards against pid reuse)?
    fn is_tb(&self, pid: u32) -> bool;
    fn signal(&self, pid: u32, sig: i32) -> io::Result<()>;
}

pub struct RealProcs;

impl Procs for RealProcs {
    fn alive(&self, pid: u32) -> bool {
        if pid == 0 || pid > i32::MAX as u32 {
            return false;
        }
        // SAFETY: signal 0 only checks for existence / permission.
        let rc = unsafe { libc::kill(pid as libc::pid_t, 0) };
        rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
    }

    fn is_tb(&self, pid: u32) -> bool {
        let Ok(pid) = i32::try_from(pid) else { return false };
        let mut buf = [0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
        // SAFETY: the buffer is valid for the stated length.
        let count = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
        count > 0 && is_tb_path(buf.split(|b| *b == 0).next().unwrap_or_default())
    }

    fn signal(&self, pid: u32, sig: i32) -> io::Result<()> {
        let pid = i32::try_from(pid).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        // SAFETY: plain kill(2); the caller verified the process identity.
        if unsafe { libc::kill(pid, sig) } == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
    }
}

/// The executable must be named exactly `tb`.
pub fn is_tb_path(path: &[u8]) -> bool {
    path.rsplit(|b| *b == b'/').next() == Some(b"tb")
}

/// Is the process the state file refers to still the tunnel? A dead pid, or a
/// pid reused by another program, is not.
pub fn tunnel_running(procs: &dyn Procs, pid: u32) -> bool {
    procs.alive(pid) && procs.is_tb(pid)
}

/// What `tb stop` does for a given situation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    /// A tb up holds the lock and its pid is the tunnel: signal it.
    Terminate,
    /// No tb up is running: restore the system from the state file.
    /// `force` is set when the recorded pid is alive but is not a tunnel.
    Recover { force: bool },
    /// Somebody holds the lock but the state does not describe a running
    /// tunnel (another tb is starting or recovering): do not interfere.
    Busy,
}

pub fn plan(running: bool, pid_alive: bool, lock_held: bool) -> Plan {
    match (running, lock_held) {
        (true, true) => Plan::Terminate,
        (_, true) => Plan::Busy,
        (_, false) => Plan::Recover { force: pid_alive },
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The process exited after SIGTERM and ran its own teardown.
    Graceful,
    /// The process ignored SIGTERM (or hung) and was killed.
    Forced,
}

fn wait_gone(procs: &dyn Procs, pid: u32, limit: Duration) -> bool {
    let deadline = Instant::now() + limit;
    loop {
        if !tunnel_running(procs, pid) {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(POLL);
    }
}

/// Ask the tunnel to stop; kill it when it does not within `term_wait`.
pub fn terminate(procs: &dyn Procs, pid: u32, term_wait: Duration, kill_wait: Duration) -> Result<Outcome> {
    if !tunnel_running(procs, pid) {
        return Ok(Outcome::Graceful);
    }
    if let Err(e) = procs.signal(pid, libc::SIGTERM) {
        if e.raw_os_error() == Some(libc::ESRCH) {
            return Ok(Outcome::Graceful);
        }
        return Err(e.into());
    }
    if wait_gone(procs, pid, term_wait) {
        return Ok(Outcome::Graceful);
    }
    // Re-verify right before the lethal signal.
    if !tunnel_running(procs, pid) {
        return Ok(Outcome::Graceful);
    }
    if let Err(e) = procs.signal(pid, libc::SIGKILL) {
        if e.raw_os_error() != Some(libc::ESRCH) {
            return Err(e.into());
        }
    }
    if wait_gone(procs, pid, kill_wait) {
        return Ok(Outcome::Forced);
    }
    bail!("tb (pid {pid}) 를 강제로 종료하지 못했습니다.");
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Fake process table: SIGTERM is honoured after `term_delay` polls, or
    /// ignored; SIGKILL always works.
    struct Fake {
        alive: RefCell<bool>,
        tb: bool,
        honours_term: bool,
        sent: RefCell<Vec<i32>>,
        // polls of `alive` before a SIGTERM takes effect
        delay: RefCell<u32>,
        term_seen: RefCell<bool>,
    }

    impl Fake {
        fn new(honours_term: bool, tb: bool) -> Self {
            Self {
                alive: RefCell::new(true),
                tb,
                honours_term,
                sent: RefCell::new(vec![]),
                delay: RefCell::new(2),
                term_seen: RefCell::new(false),
            }
        }
    }

    impl Procs for Fake {
        fn alive(&self, _: u32) -> bool {
            if *self.term_seen.borrow() && self.honours_term {
                let mut d = self.delay.borrow_mut();
                if *d == 0 {
                    *self.alive.borrow_mut() = false;
                } else {
                    *d -= 1;
                }
            }
            *self.alive.borrow()
        }
        fn is_tb(&self, _: u32) -> bool {
            self.tb
        }
        fn signal(&self, _: u32, sig: i32) -> io::Result<()> {
            self.sent.borrow_mut().push(sig);
            if sig == libc::SIGKILL {
                *self.alive.borrow_mut() = false;
            } else {
                *self.term_seen.borrow_mut() = true;
            }
            Ok(())
        }
    }

    const SHORT: Duration = Duration::from_millis(400);

    #[test]
    fn graceful_when_sigterm_is_honoured() {
        let f = Fake::new(true, true);
        assert_eq!(terminate(&f, 1, Duration::from_secs(5), SHORT).unwrap(), Outcome::Graceful);
        assert_eq!(*f.sent.borrow(), vec![libc::SIGTERM]);
    }

    #[test]
    fn escalates_to_sigkill_when_sigterm_is_ignored() {
        let f = Fake::new(false, true);
        assert_eq!(terminate(&f, 1, SHORT, SHORT).unwrap(), Outcome::Forced);
        assert_eq!(*f.sent.borrow(), vec![libc::SIGTERM, libc::SIGKILL]);
    }

    #[test]
    fn never_signals_a_process_that_is_not_tb() {
        let f = Fake::new(false, false);
        assert_eq!(terminate(&f, 1, SHORT, SHORT).unwrap(), Outcome::Graceful);
        assert!(f.sent.borrow().is_empty());
    }

    #[test]
    fn fails_loudly_when_even_sigkill_does_not_work() {
        struct Immortal;
        impl Procs for Immortal {
            fn alive(&self, _: u32) -> bool { true }
            fn is_tb(&self, _: u32) -> bool { true }
            fn signal(&self, _: u32, _: i32) -> io::Result<()> { Ok(()) }
        }
        assert!(terminate(&Immortal, 1, Duration::from_millis(100), Duration::from_millis(100)).is_err());
    }

    #[test]
    fn plan_table() {
        assert_eq!(plan(true, true, true), Plan::Terminate);
        // lock held by someone but the recorded pid is not the tunnel
        assert_eq!(plan(false, false, true), Plan::Busy);
        assert_eq!(plan(false, true, true), Plan::Busy);
        // nobody holds the lock: recover; force when the pid was reused
        assert_eq!(plan(false, false, false), Plan::Recover { force: false });
        assert_eq!(plan(false, true, false), Plan::Recover { force: true });
        assert_eq!(plan(true, true, false), Plan::Recover { force: true });
    }

    #[test]
    fn tb_path_check() {
        assert!(is_tb_path(b"/Applications/TetherBypass.app/Contents/MacOS/tb"));
        assert!(is_tb_path(b"tb"));
        assert!(!is_tb_path(b"/usr/bin/tbx"));
        assert!(!is_tb_path(b"/usr/bin/sleep"));
        assert!(!is_tb_path(b"/some/tb/other"));
        assert!(!is_tb_path(b""));
    }

    // ---- real processes (harmless dummies named `tb`) ----

    struct Dummy {
        dir: std::path::PathBuf,
        pid: u32,
    }

    /// A copied system binary no longer runs with its original signature.
    fn resign(exe: &std::path::Path) {
        let status = std::process::Command::new("codesign")
            .args(["--force", "--sign", "-"])
            .arg(exe)
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(status.success());
    }

    /// Copy `source` to `<tmp>/tb` and run it with `args`; a thread reaps it
    /// so that an exited dummy does not linger as a zombie.
    fn spawn_dummy(source: &str, args: &[&str], ignore_term: bool) -> Dummy {
        let dir = std::env::temp_dir().join(format!("tb-stop-test-{}-{}", std::process::id(), args.len()));
        let dir = dir.join(format!("{:?}", Instant::now()).replace(|c: char| !c.is_ascii_alphanumeric(), ""));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("tb");
        std::fs::copy(source, &exe).unwrap();
        resign(&exe);
        use std::os::unix::process::CommandExt;
        let mut command = std::process::Command::new(&exe);
        if ignore_term {
            // An ignored signal stays ignored across exec.
            unsafe {
                command.pre_exec(|| {
                    libc::signal(libc::SIGTERM, libc::SIG_IGN);
                    Ok(())
                });
            }
        }
        let mut child = command
            .args(args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id();
        std::thread::spawn(move || {
            let _ = child.wait();
        });
        std::thread::sleep(Duration::from_millis(400));
        Dummy { dir, pid }
    }

    impl Drop for Dummy {
        fn drop(&mut self) {
            let _ = RealProcs.signal(self.pid, libc::SIGKILL);
            std::fs::remove_dir_all(&self.dir).ok();
        }
    }

    #[test]
    fn real_process_exits_on_sigterm() {
        let d = spawn_dummy("/bin/sleep", &["60"], false);
        assert!(tunnel_running(&RealProcs, d.pid));
        let out = terminate(&RealProcs, d.pid, Duration::from_secs(5), Duration::from_secs(2)).unwrap();
        assert_eq!(out, Outcome::Graceful);
        assert!(!tunnel_running(&RealProcs, d.pid));
    }

    #[test]
    fn real_process_ignoring_sigterm_is_killed() {
        let d = spawn_dummy("/bin/sleep", &["60"], true);
        assert!(tunnel_running(&RealProcs, d.pid), "dummy did not start");
        let started = Instant::now();
        let out = terminate(&RealProcs, d.pid, Duration::from_millis(800), Duration::from_secs(3)).unwrap();
        assert_eq!(out, Outcome::Forced);
        assert!(started.elapsed() < Duration::from_secs(6));
        assert!(!tunnel_running(&RealProcs, d.pid));
    }

    #[test]
    fn a_process_not_named_tb_is_left_alone() {
        let dir = std::env::temp_dir().join(format!("tb-stop-other-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("other");
        std::fs::copy("/bin/sleep", &exe).unwrap();
        resign(&exe);
        let mut child = std::process::Command::new(&exe).arg("30").spawn().unwrap();
        assert!(!tunnel_running(&RealProcs, child.id()));
        assert_eq!(
            terminate(&RealProcs, child.id(), Duration::from_millis(200), Duration::from_millis(200)).unwrap(),
            Outcome::Graceful
        );
        assert!(child.try_wait().unwrap().is_none(), "must not have been signalled");
        child.kill().unwrap();
        child.wait().unwrap();
        std::fs::remove_dir_all(&dir).ok();
    }
}
