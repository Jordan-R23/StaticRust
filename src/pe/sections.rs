use serde::Serialize;

use crate::{Error, Result};

pub const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
pub const SCN_MEM_READ: u32 = 0x4000_0000;
pub const SCN_MEM_WRITE: u32 = 0x8000_0000;
pub const SCN_CNT_CODE: u32 = 0x0000_0020;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SectionPerms {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

impl SectionPerms {
    #[must_use]
    pub const fn from_characteristics(flags: u32) -> Self {
        Self {
            read: flags & SCN_MEM_READ != 0,
            write: flags & SCN_MEM_WRITE != 0,
            execute: flags & SCN_MEM_EXECUTE != 0,
        }
    }

    #[must_use]
    pub const fn is_rwx(self) -> bool {
        self.read && self.write && self.execute
    }

    #[must_use]
    pub fn label(self) -> String {
        format!(
            "{}{}{}",
            if self.read { "r" } else { "-" },
            if self.write { "w" } else { "-" },
            if self.execute { "x" } else { "-" },
        )
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Section {
    pub name: String,
    pub virtual_address: u32,
    pub virtual_size: u32,
    pub raw_offset: u32,
    pub raw_size: u32,
    pub characteristics: u32,
    pub permissions: SectionPerms,
    pub entropy: f64,
}

pub fn shannon_entropy(bytes: &[u8]) -> Result<f64> {
    if bytes.is_empty() {
        return Ok(0.0);
    }
    let mut counts = [0u64; 256];
    for &byte in bytes {
        counts[usize::from(byte)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count == 0 {
            continue;
        }
        let probability = count as f64 / len;
        entropy -= probability * probability.log2();
    }
    Ok(entropy)
}

pub fn inspect_sections(bytes: &[u8]) -> Result<Vec<Section>> {
    let pe = super::open_pe(bytes)?;
    let mut sections = Vec::with_capacity(pe.sections.len());
    for table in &pe.sections {
        let raw = raw_bytes(bytes, table.pointer_to_raw_data, table.size_of_raw_data)?;
        sections.push(Section {
            name: section_name(table),
            virtual_address: table.virtual_address,
            virtual_size: table.virtual_size,
            raw_offset: table.pointer_to_raw_data,
            raw_size: table.size_of_raw_data,
            characteristics: table.characteristics,
            permissions: SectionPerms::from_characteristics(table.characteristics),
            entropy: shannon_entropy(raw)?,
        });
    }
    Ok(sections)
}

fn section_name(table: &goblin::pe::section_table::SectionTable) -> String {
    if let Some(real) = &table.real_name {
        return real.trim_end_matches('\0').to_string();
    }
    let end = table
        .name
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(table.name.len());
    String::from_utf8_lossy(&table.name[..end]).into_owned()
}

fn raw_bytes(bytes: &[u8], pointer: u32, size: u32) -> Result<&[u8]> {
    if size == 0 {
        return Ok(&[]);
    }
    let start = usize::try_from(pointer).map_err(|_| Error::Truncated {
        needed: bytes.len().saturating_add(1),
        available: bytes.len(),
    })?;
    let len = usize::try_from(size).map_err(|_| Error::Truncated {
        needed: bytes.len().saturating_add(1),
        available: bytes.len(),
    })?;
    let end = start.checked_add(len).ok_or(Error::Truncated {
        needed: bytes.len().saturating_add(1),
        available: bytes.len(),
    })?;
    bytes.get(start..end).ok_or(Error::Truncated {
        needed: end,
        available: bytes.len(),
    })
}
