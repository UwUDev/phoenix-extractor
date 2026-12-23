mod appimage;
mod binary_scan;
mod capture;
mod certificates;
mod fake_discord;
#[cfg_attr(windows, path = "phoenix_process_windows.rs")]
mod phoenix_process;
mod qr_login;
mod report;
mod signature_mask;

use anyhow::{Context, Result, bail};
use capture::Capture;
use std::{env, path::Path, sync::Arc, time::Duration};

const SCRATCH: &str = "/tmp/extractor";

#[tokio::main]
async fn main() -> Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let [appimage, output] = args.as_slice() else {
        bail!("usage: phoenix-extractor <Discord.AppImage> <output dir>");
    };
    #[cfg(windows)]
    if env::var_os("GITHUB_ACTIONS").is_none() {
        bail!("run it in GitHub Actions: it changes the system and does not restore it");
    }
    #[cfg(unix)]
    if env::var_os("PHOENIX_EXTRACTOR_CONTAINER").is_none() {
        bail!("run it with ./extract.sh: it must stay in the offline container");
    }
    let scratch = Path::new(SCRATCH);
    std::fs::create_dir_all(scratch)?;
    println!("[1/4] unpacking the AppImage");
    let app = appimage::unpack(Path::new(appimage), scratch)?;
    let scan = binary_scan::scan(&app.binary)?;
    let masks = signature_mask::read(&app.binary)?;

    println!("[2/4] starting the fake Discord");
    let certs = certificates::create(scratch)?;
    let capture = Arc::new(Capture::default());
    fake_discord::start(certs, capture.clone()).await?;
    #[cfg(unix)]
    let screen = phoenix_process::start_screen()?;

    println!("[3/4] signing in with a fake account");
    {
        let _phoenix = phoenix_process::launch(&app, "login")?;
        let found = capture
            .wait(Duration::from_secs(90), |c| c.identify().is_some())
            .await;
        // lets the messages after the identify go out
        if found {
            let more = |c: &capture::Data| c.gateway().is_some_and(|g| g.messages.len() > 1);
            capture.wait(Duration::from_secs(60), more).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
        }
        if !found {
            phoenix_process::screenshot(&Path::new(output).join("failure.png"));
            let log =
                std::fs::read_to_string(phoenix_process::log_path("login")).unwrap_or_default();
            let tail: Vec<&str> = log.lines().rev().take(15).collect();
            for line in tail.iter().rev() {
                eprintln!("{line}");
            }
            for r in capture.requests() {
                eprintln!("seen: {} {}{}", r.method, r.host, r.path);
            }
            bail!("Phoenix never sent its gateway identify (see failure.png)");
        }
    }
    let login_run = capture.snapshot();

    println!("[4/4] checking the launch signature");
    let mask = report::check_mask(&masks, &report::launch_signatures(&login_run))?;
    #[cfg(unix)]
    drop(screen);

    let dir = report::write(Path::new(output), &app, &scan, &login_run, &mask)
        .context("writing the JSON files")?;
    println!("done: {dir}");
    Ok(())
}
