use crate::{
    SCRATCH,
    appimage::App,
    certificates::{BUNDLE, HOSTS},
};
use anyhow::{Result, bail};
use serde_json::Value;
use std::{
    ffi::OsStr,
    fs::{self, File},
    path::{Path, PathBuf, absolute},
    process::{Child, Command, Stdio},
};

const EDGE_OPTIONS: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\msedge.exe";
const HOSTS_FILE: &str = r"C:\Windows\System32\drivers\etc\hosts";
const TAKE_SCREENSHOT: &str = "
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $area = [Windows.Forms.Screen]::PrimaryScreen.Bounds
    $image = New-Object Drawing.Bitmap $area.Width, $area.Height
    [Drawing.Graphics]::FromImage($image).CopyFromScreen($area.Location, [Drawing.Point]::Empty, $area.Size)
    $image.Save($env:SCREENSHOT_PATH)";

pub struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = run("taskkill", &["/T", "/F", "/PID", &self.0.id().to_string()]);
        let _ = self.0.wait();
    }
}

fn run(program: &str, arguments: &[&str]) -> Result<()> {
    let output = Command::new(program).args(arguments).output()?;
    if !output.status.success() {
        let message = String::from_utf8_lossy(&output.stdout);
        bail!("{program} failed: {}", message.trim());
    }
    Ok(())
}

fn redirect_hosts() -> Result<()> {
    // Windows ignores the names after the ninth on a line
    let hosts: String = HOSTS
        .iter()
        .map(|host| format!("127.0.0.1 {host}\n"))
        .collect();
    Ok(fs::write(HOSTS_FILE, hosts)?)
}

// Phoenix only shows the QR code when it can't open a browser
fn break_browser() -> Result<()> {
    let missing_debugger = ["/v", "Debugger", "/d", "missing", "/f"];
    run(
        "reg",
        &[&["add", EDGE_OPTIONS], &missing_debugger[..]].concat(),
    )
}

fn block_network(folder: &Path) -> Result<()> {
    for entry in fs::read_dir(folder)? {
        let path = entry?.path();
        if path.is_dir() {
            block_network(&path)?;
        } else if path.extension() == Some(OsStr::new("exe")) {
            let program = format!("program={}", path.display());
            let rule = ["advfirewall", "firewall", "add", "rule"];
            let block = ["name=phoenix", "dir=out", "action=block", &program];
            run("netsh", &[&rule[..], &block].concat())?;
        }
    }
    Ok(())
}

pub fn runtime_executable(root: &Path) -> Option<PathBuf> {
    let text = fs::read_to_string(root.join("discord-packaging.json")).ok()?;
    let packaging: Value = serde_json::from_str(&text).ok()?;
    Some(root.join(packaging["runtime_executable"].as_str()?))
}

pub fn log_path(name: &str) -> String {
    format!("{SCRATCH}/{name}.log")
}

pub fn launch(app: &App, name: &str) -> Result<Running> {
    let bundle = absolute(BUNDLE)?;
    redirect_hosts()?;
    run(
        "certutil",
        &["-addstore", "Root", &bundle.display().to_string()],
    )?;
    break_browser()?;
    block_network(&absolute(&app.root)?)?;
    let log = File::create(log_path(name))?;
    let child = Command::new(&app.binary)
        .env("SSL_CERT_FILE", bundle)
        .current_dir(&app.root)
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()?;
    Ok(Running(child))
}

pub fn screenshot(path: &Path) {
    let _ = Command::new("powershell")
        .args(["-NoProfile", "-Command", TAKE_SCREENSHOT])
        .env("SCREENSHOT_PATH", path)
        .status();
}
