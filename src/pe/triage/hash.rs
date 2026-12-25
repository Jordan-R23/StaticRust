use serde::Serialize;

use crate::pe::sections::Section;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RichTool {
    pub product: u16,
    pub build: u16,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RichHeaderInfo {
    pub hash: String,
    pub entries: u32,
    pub tools: Vec<RichTool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct ChecksumInfo {
    pub stored: u32,
    pub computed: u32,
    pub matches: bool,
}

pub(crate) fn imphash(imports: &[goblin::pe::import::Import<'_>]) -> Option<String> {
    if imports.is_empty() {
        return None;
    }
    let mut parts = Vec::with_capacity(imports.len());
    for import in imports {
        let dll = dll_stem(import.dll);
        let function = if ordinal_import(import) {
            format!("ord{}", import.ordinal)
        } else {
            import.name.to_ascii_lowercase()
        };
        parts.push(format!("{dll}.{function}"));
    }
    Some(md5_hex(parts.join(",").as_bytes()))
}

pub(crate) fn rich_header(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> Option<RichHeaderInfo> {
    let rich = pe.header.rich_header?;
    let start = usize::try_from(rich.start_offset).ok()?;
    let end = usize::try_from(rich.end_offset).ok()?;
    let encoded = bytes.get(start..end)?;
    if encoded.is_empty() || !encoded.len().is_multiple_of(4) {
        return None;
    }
    let mut clear = encoded.to_vec();
    for chunk in clear.as_chunks_mut::<4>().0 {
        let dword = u32::from_le_bytes(*chunk) ^ rich.key;
        *chunk = dword.to_le_bytes();
    }
    if !clear.starts_with(b"DanS") {
        return None;
    }
    let mut tools = Vec::new();
    let mut entries = 0u32;
    for item in rich.metadatas() {
        let Ok(meta) = item else {
            break;
        };
        entries = entries.saturating_add(1);
        if tools.len() < 24 {
            tools.push(RichTool {
                product: meta.product,
                build: meta.build,
                count: meta.use_count,
            });
        }
    }
    Some(RichHeaderInfo {
        hash: md5_hex(&clear),
        entries,
        tools,
    })
}

pub(crate) fn checksum(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> ChecksumInfo {
    let stored = pe
        .header
        .optional_header
        .map(|header| header.windows_fields.check_sum)
        .unwrap_or(0);
    let offset = pe.header.dos_header.pe_pointer.saturating_add(0x58) as usize;
    let computed = image_checksum(bytes, offset);
    ChecksumInfo {
        stored,
        computed,
        matches: stored == computed,
    }
}

pub(crate) fn image_checksum(bytes: &[u8], checksum_offset: usize) -> u32 {
    let remainder = bytes.len() % 4;
    let padded = if remainder == 0 { 0 } else { 4 - remainder };
    let words = (bytes.len() + padded) / 4;
    let skip = checksum_offset
        .is_multiple_of(4)
        .then_some(checksum_offset / 4);
    let mut checksum: u64 = 0;
    for index in 0..words {
        if Some(index) == skip {
            continue;
        }
        let start = index * 4;
        let mut dword = [0u8; 4];
        if start < bytes.len() {
            let end = (start + 4).min(bytes.len());
            dword[..end - start].copy_from_slice(&bytes[start..end]);
        }
        let dword = u64::from(u32::from_le_bytes(dword));
        checksum = (checksum & 0xffff_ffff) + dword + (checksum >> 32);
        if checksum > 0x1_0000_0000 {
            checksum = (checksum & 0xffff_ffff) + (checksum >> 32);
        }
    }
    checksum = (checksum & 0xffff) + (checksum >> 16);
    checksum += checksum >> 16;
    checksum &= 0xffff;
    u32::try_from(checksum.saturating_add(bytes.len() as u64)).unwrap_or(u32::MAX)
}

pub(crate) fn section_for_rva(sections: &[Section], rva: u32) -> Option<&Section> {
    sections.iter().find(|section| {
        let span = section_span(section);
        span > 0
            && rva >= section.virtual_address
            && rva < section.virtual_address.saturating_add(span)
    })
}

pub(crate) fn rva_to_offset(sections: &[Section], rva: u32) -> Option<usize> {
    let section = section_for_rva(sections, rva)?;
    if section.raw_size == 0 {
        return None;
    }
    let delta = rva.checked_sub(section.virtual_address)?;
    if delta >= section.raw_size {
        return None;
    }
    usize::try_from(section.raw_offset.saturating_add(delta)).ok()
}

pub(crate) fn section_span(section: &Section) -> u32 {
    if section.virtual_size > 0 {
        section.virtual_size
    } else {
        section.raw_size
    }
}

fn ordinal_import(import: &goblin::pe::import::Import<'_>) -> bool {
    let Some(rest) = import.name.strip_prefix("ORDINAL ") else {
        return false;
    };
    rest.parse::<u16>().ok() == Some(import.ordinal)
}

fn dll_stem(name: &str) -> String {
    let base = name.rsplit(['\\', '/']).next().unwrap_or(name);
    let lower = base.to_ascii_lowercase();
    match lower.rsplit_once('.') {
        Some((stem, "dll" | "ocx" | "sys")) => stem.to_string(),
        _ => lower,
    }
}

pub(crate) fn md5_hex(bytes: &[u8]) -> String {
    use md5::Digest as _;
    hex::encode(md5::Md5::digest(bytes))
}

pub(crate) fn hex_preview(bytes: &[u8], max: usize) -> String {
    bytes
        .iter()
        .take(max)
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn imphash_matches_the_pefile_string() {
        let hash = md5_hex(b"kernel32.getprocaddress,kernel32.loadlibrarya");
        let dll = dll_stem(r"C:\Windows\System32\KERNEL32.DLL");
        assert_eq!(dll, "kernel32");
        let built = format!("{dll}.getprocaddress,{dll}.loadlibrarya");
        assert_eq!(md5_hex(built.as_bytes()), hash);
        assert_eq!(dll_stem("COMCTL32.OCX"), "comctl32");
        assert_eq!(dll_stem("driver.sys"), "driver");
    }

    #[test]
    fn checksum_folds_like_imagehlp() {
        assert_eq!(image_checksum(&[0; 8], 0), 8);
        assert_eq!(image_checksum(&[1, 0, 0, 0, 2, 0, 0, 0], 0), 10);
        assert_eq!(image_checksum(&0x0001_FFFFu32.to_le_bytes(), 8), 5);
    }
}
