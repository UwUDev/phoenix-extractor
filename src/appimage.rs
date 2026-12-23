#[cfg(windows)]
use crate::phoenix_process::runtime_executable;
use anyhow::{Result, bail};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

pub struct App {
    pub file_name: String,
    pub sha256: String,
    pub root: PathBuf,
    pub binary: PathBuf,
}

// the squashfs part follows the end of the ELF
fn squashfs_offset(elf: &[u8]) -> Result<u64> {
    if elf.len() < 64 || &elf[..4] != b"\x7fELF" || elf[4] != 2 {
        bail!("not a 64-bit ELF AppImage");
    }
    let section_headers = u64::from_le_bytes(elf[0x28..0x30].try_into()?);
    let entry_size = u16::from_le_bytes(elf[0x3a..0x3c].try_into()?) as u64;
    let entries = u16::from_le_bytes(elf[0x3c..0x3e].try_into()?) as u64;
    let offset = section_headers + entry_size * entries;
    let magic = usize::try_from(offset)?;
    if elf.get(magic..magic + 4) != Some(b"hsqs") {
        bail!("no squashfs found after the ELF header");
    }
    Ok(offset)
}

pub fn unpack(appimage: &Path, scratch: &Path) -> Result<App> {
    if appimage.is_dir() {
        let binary = appimage.join("bin/discord-phoenix");
        #[cfg(windows)]
        let binary = runtime_executable(appimage).unwrap_or(binary);
        if !binary.exists() {
            bail!("bin/discord-phoenix not found: is it really Phoenix?");
        }
        return Ok(App {
            file_name: env_name(appimage),
            sha256: std::env::var("PACKAGE_SHA256").unwrap_or_default(),
            root: appimage.to_path_buf(),
            binary,
        });
    }
    let data = fs::read(appimage)?;
    let offset = squashfs_offset(&data)?;
    let root = scratch.join("app");
    let status = Command::new("unsquashfs")
        .args(["-q", "-n", "-no-xattrs", "-o", &offset.to_string(), "-d"])
        .arg(&root)
        .arg(appimage)
        .status()?;
    if !status.success() {
        bail!("unsquashfs failed");
    }
    let binary = root.join("usr/bin/discord-phoenix");
    if !binary.exists() {
        bail!("usr/bin/discord-phoenix not found: is it really Phoenix?");
    }
    Ok(App {
        file_name: env_name(appimage),
        sha256: Sha256::digest(&data)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
        root,
        binary,
    })
}

// the container mounts the file under a fixed name
fn env_name(path: &Path) -> String {
    std::env::var("APPIMAGE_NAME").unwrap_or_else(|_| {
        path.file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned()
    })
}
