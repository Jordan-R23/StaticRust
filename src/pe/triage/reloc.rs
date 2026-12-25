use serde::Serialize;

use crate::pe::parser::PeHeaders;
use crate::pe::sections::Section;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct RelocationInfo {
    pub present: bool,
    pub blocks: u32,
    pub entries: u32,
    pub truncated: bool,
}

pub(crate) fn relocations(
    bytes: &[u8],
    headers: &PeHeaders,
    sections: &[Section],
) -> RelocationInfo {
    let Some(directory) = headers
        .optional
        .data_directories
        .iter()
        .find(|dir| dir.name == "relocation")
    else {
        return RelocationInfo::default();
    };
    if directory.virtual_address == 0 || directory.size < 8 {
        return RelocationInfo::default();
    }
    let Some(mut offset) = rva_to_file(sections, directory.virtual_address) else {
        return RelocationInfo {
            present: true,
            ..RelocationInfo::default()
        };
    };
    let end = offset
        .saturating_add(directory.size as usize)
        .min(bytes.len());
    let mut blocks = 0u32;
    let mut entries = 0u32;
    let mut truncated = false;
    while offset + 8 <= end {
        if blocks >= 4096 {
            truncated = true;
            break;
        }
        let block_size =
            u32::from_le_bytes(bytes[offset + 4..offset + 8].try_into().unwrap_or([0; 4]));
        if block_size < 8 {
            break;
        }
        let next = offset.saturating_add(block_size as usize);
        if next > bytes.len() || next <= offset {
            break;
        }
        let count = (block_size - 8) / 2;
        blocks = blocks.saturating_add(1);
        entries = entries.saturating_add(count);
        offset = next;
    }
    RelocationInfo {
        present: true,
        blocks,
        entries,
        truncated,
    }
}

fn rva_to_file(sections: &[Section], rva: u32) -> Option<usize> {
    for section in sections {
        let span = section.virtual_size.max(section.raw_size);
        let end = section.virtual_address.saturating_add(span);
        if rva < section.virtual_address || rva >= end {
            continue;
        }
        let delta = rva - section.virtual_address;
        if delta >= section.raw_size {
            return None;
        }
        return usize::try_from(section.raw_offset.saturating_add(delta)).ok();
    }
    None
}
