//! Windows launcher and lifetime control for the WinForms frontend.

use std::io::{Read, Write};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::Arc;

use anyhow::Result;
use tokio::sync::Notify;

pub fn launch(start: bool) -> Result<()> {
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let mut gui = Command::new("powershell.exe")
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
