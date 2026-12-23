// finds the code that reads a table of positions and clears those bits
use anyhow::{Context, Result};
use memmap2::Mmap;
use std::{collections::BTreeMap, fs::File, path::Path};

#[cfg(unix)]
const CONSTANTS: &str = ".rodata";
#[cfg(windows)]
const CONSTANTS: &str = ".rdata";
const CODE_WINDOW: usize = 96;
const MIN_POSITIONS: usize = 4;

struct Section {
    address: u64,
    offset: usize,
    size: usize,
}

fn number<const N: usize>(data: &[u8], at: usize) -> Option<[u8; N]> {
    data.get(at..at + N)?.try_into().ok()
}

#[cfg(unix)]
fn section(elf: &[u8], wanted: &str) -> Option<Section> {
    let u64_at = |at| Some(u64::from_le_bytes(number(elf, at)?));
    let u32_at = |at| Some(u32::from_le_bytes(number(elf, at)?));
    let u16_at = |at| Some(u16::from_le_bytes(number(elf, at)?));
    let table = u64_at(0x28)? as usize;
    let size = u16_at(0x3a)? as usize;
    let count = u16_at(0x3c)? as usize;
    let names = u64_at(table + u16_at(0x3e)? as usize * size + 0x18)? as usize;
    (0..count).find_map(|i| {
        let header = table + i * size;
        let name = elf.get(names + u32_at(header)? as usize..)?;
        (name.starts_with(wanted.as_bytes()) && name.get(wanted.len()) == Some(&0)).then_some(())?;
        Some(Section {
            address: u64_at(header + 0x10)?,
            offset: u64_at(header + 0x18)? as usize,
            size: u64_at(header + 0x20)? as usize,
        })
    })
}

// https://learn.microsoft.com/windows/win32/debug/pe-format
#[cfg(windows)]
fn section(pe: &[u8], wanted: &str) -> Option<Section> {
    let u32_at = |at| Some(u32::from_le_bytes(number(pe, at)?));
    let u16_at = |at| Some(u16::from_le_bytes(number(pe, at)?));
    let header = u32_at(0x3c)? as usize;
    let count = u16_at(header + 6)? as usize;
    let table = header + 24 + u16_at(header + 20)? as usize;
    (0..count).find_map(|i| {
        let entry = table + i * 40;
        let name: [u8; 8] = number(pe, entry)?;
        (name.split(|&byte| byte == 0).next() == Some(wanted.as_bytes())).then_some(())?;
        let memory_size = u32_at(entry + 8)?;
        let file_size = u32_at(entry + 16)?;
        Some(Section {
            address: u32_at(entry + 12)? as u64,
            offset: u32_at(entry + 20)? as usize,
            size: memory_size.min(file_size) as usize,
        })
    })
}

// ascending u64 below 128
fn positions(data: &[u8]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for chunk in data.as_chunks::<8>().0 {
        let value = u64::from_le_bytes(*chunk);
        if value >= 128 || out.last().is_some_and(|&last| value <= last as u64) {
            break;
        }
        out.push(value as u32);
    }
    out
}

// byte index (shr 3), 128 bits limit, then clear (and)
fn clears_bits(code: &[u8]) -> bool {
    let has = |test: &dyn Fn(&[u8]) -> bool, size| code.windows(size).any(test);
    has(&|w| w[0] == 0xc1 && w[1] & 0xf8 == 0xe8 && w[2] == 3, 3)
        && has(&|w| w[0] == 0x81 && w[2..] == [0x80, 0, 0, 0], 6)
        && has(
            &|w| w[0] == 0x20 && w[1] & 0x07 == 0x04 && w[1] >> 6 != 3,
            2,
        )
}

fn find(elf: &[u8]) -> Option<BTreeMap<u128, Vec<u32>>> {
    let text = section(elf, ".text")?;
    let rodata = section(elf, CONSTANTS)?;
    let code = elf.get(text.offset..text.offset + text.size)?;
    let data = elf.get(rodata.offset..rodata.offset + rodata.size)?;
    let mut found = BTreeMap::new();
    for (at, w) in code.windows(7).enumerate() {
        // lea reg, [rip + x]
        if w[0] & 0xfb != 0x48 || w[1] != 0x8d || w[2] & 0xc7 != 5 {
            continue;
        }
        let next = text.address + at as u64 + 7;
        let shift = i32::from_le_bytes([w[3], w[4], w[5], w[6]]) as i64;
        let target = next.wrapping_add_signed(shift).wrapping_sub(rodata.address);
        let Some(bytes) = usize::try_from(target).ok().and_then(|t| data.get(t..)) else {
            continue;
        };
        let list = positions(&bytes[..bytes.len().min(8 * 64)]);
        let after = &code[at..code.len().min(at + CODE_WINDOW)];
        if list.len() >= MIN_POSITIONS && clears_bits(after) {
            // position 0 is the leftmost bit
            found.insert(list.iter().fold(0, |mask, p| mask | 1 << (127 - p)), list);
        }
    }
    Some(found)
}

pub fn read(binary: &Path) -> Result<BTreeMap<u128, Vec<u32>>> {
    let map = unsafe { Mmap::map(&File::open(binary)?)? };
    find(&map).context("unexpected ELF layout")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stops_at_the_end_of_the_table() {
        let mut data: Vec<u8> = [8u64, 19, 27, 116]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        data.extend(b"Discord Client0.0.120...");
        assert_eq!(positions(&data), [8, 19, 27, 116]);
    }
}
