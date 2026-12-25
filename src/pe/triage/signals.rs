use std::time::{SystemTime, UNIX_EPOCH};

use iced_x86::{Decoder, DecoderOptions, Formatter, NasmFormatter};
use serde::Serialize;

use super::hash::{hex_preview, rva_to_offset, section_for_rva, section_span};
use crate::pe::Severity;
use crate::pe::imports::{ImportTable, ImportedDll, ImportedFunction, lookup, mitre_technique};
use crate::pe::parser::{MACHINE_AMD64, MACHINE_I386, PeHeaders};
use crate::pe::sections::{SCN_CNT_CODE, Section};
use crate::report::Finding;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DisasmLine {
    pub rva: u32,
    pub bytes: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct EntryPoint {
    pub rva: u32,
    pub va: u64,
    pub section: Option<String>,
    pub executable: bool,
    pub file_offset: Option<u32>,
    pub past_raw: bool,
    pub instructions: Vec<DisasmLine>,
    pub preview_hex: String,
    pub note: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsCallback {
    pub va: u64,
    pub rva: Option<u32>,
    pub section: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct TlsInfo {
    pub present: bool,
    pub address_of_callbacks: u64,
    pub callbacks: Vec<TlsCallback>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct Overlay {
    pub present: bool,
    pub offset: u64,
    pub size: u64,
    pub entropy: f64,
    pub preview_hex: String,
    pub authenticode_only: bool,
    pub payload_size: u64,
    pub payload_entropy: f64,
    pub note: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct DebugInfo {
    pub pdb_path: Option<String>,
    pub guid: Option<String>,
    pub age: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ClrInfo {
    pub present: bool,
    pub version: Option<String>,
    pub il_only: bool,
}

pub(crate) fn entry_point(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    sections: &[Section],
) -> EntryPoint {
    let rva = pe.entry;
    let va = pe.image_base.saturating_add(u64::from(rva));
    let section = section_for_rva(sections, rva);
    let executable = section.is_some_and(section_executable);
    let past_raw = section.is_some_and(|item| {
        let delta = rva.saturating_sub(item.virtual_address);
        item.raw_size == 0 || delta >= item.raw_size
    });
    let file_offset = rva_to_offset(sections, rva).and_then(|offset| u32::try_from(offset).ok());
    let mut note = None;
    let mut instructions = Vec::new();
    let preview = file_offset
        .and_then(|offset| bytes.get(offset as usize..))
        .unwrap_or(&[]);
    let machine = pe.header.coff_header.machine;
    if rva == 0 && pe.is_lib {
        note = Some("This DLL has no entry point. The loader will not call one.".to_string());
    } else if file_offset.is_none() {
        note = Some("The entry point has no bytes on disk.".to_string());
    } else if !matches!(machine, MACHINE_I386 | MACHINE_AMD64) {
        note = Some("Disassembly is shown only for x86 and x64.".to_string());
    } else {
        let bitness = if machine == MACHINE_AMD64 { 64 } else { 32 };
        instructions = disassemble(&preview[..preview.len().min(64)], va, rva, bitness);
        if instructions.is_empty() {
            note = Some("The bytes at the entry point did not decode as instructions.".to_string());
        }
    }
    EntryPoint {
        rva,
        va,
        section: section.map(|item| item.name.clone()),
        executable,
        file_offset,
        past_raw,
        instructions,
        preview_hex: hex_preview(preview, 32),
        note,
    }
}

fn disassemble(bytes: &[u8], va: u64, rva: u32, bitness: u32) -> Vec<DisasmLine> {
    let mut decoder = Decoder::with_ip(bitness, bytes, va, DecoderOptions::NONE);
    let mut formatter = NasmFormatter::new();
    let mut lines = Vec::new();
    let mut text = String::new();
    while decoder.can_decode() && lines.len() < 8 {
        let instruction = decoder.decode();
        if instruction.is_invalid() {
            break;
        }
        text.clear();
        formatter.format(&instruction, &mut text);
        let length = instruction.len();
        let start = usize::try_from(instruction.ip().saturating_sub(va)).unwrap_or(0);
        let raw = bytes.get(start..start + length).unwrap_or(&[]);
        let next_rva = rva.saturating_add(u32::try_from(start).unwrap_or(0));
        lines.push(DisasmLine {
            rva: next_rva,
            bytes: hex_preview(raw, raw.len()),
            text: text.clone(),
        });
    }
    lines
}

pub(crate) fn tls(pe: &goblin::pe::PE<'_>, sections: &[Section]) -> TlsInfo {
    let Some(data) = &pe.tls_data else {
        return TlsInfo::default();
    };
    let callbacks = data
        .callbacks
        .iter()
        .copied()
        .filter(|va| *va != 0)
        .map(|va| {
            let rva = va
                .checked_sub(pe.image_base)
                .and_then(|value| u32::try_from(value).ok());
            TlsCallback {
                va,
                section: rva.and_then(|value| {
                    section_for_rva(sections, value).map(|item| item.name.clone())
                }),
                rva,
            }
        })
        .collect();
    TlsInfo {
        present: true,
        address_of_callbacks: data.image_tls_directory.address_of_callbacks,
        callbacks,
    }
}

pub(crate) fn overlay(bytes: &[u8], pe: &goblin::pe::PE<'_>, sections: &[Section]) -> Overlay {
    let end = sections
        .iter()
        .map(|section| u64::from(section.raw_offset) + u64::from(section.raw_size))
        .max()
        .unwrap_or(0);
    if end >= bytes.len() as u64 || end == 0 {
        return Overlay {
            note: "No bytes follow the last section.".to_string(),
            ..Overlay::default()
        };
    }
    let tail = &bytes[end as usize..];
    let cert = pe
        .header
        .optional_header
        .and_then(|header| header.data_directories.get_certificate_table().copied())
        .filter(|dir| dir.size != 0);
    let (cert_start, cert_end) = cert
        .map(|dir| {
            (
                u64::from(dir.virtual_address),
                u64::from(dir.virtual_address).saturating_add(u64::from(dir.size)),
            )
        })
        .unwrap_or((0, 0));
    let overlay_end = bytes.len() as u64;
    let overlap = range_overlap(end, overlay_end, cert_start, cert_end);
    let payload_size = (overlay_end - end).saturating_sub(overlap);
    let authenticode_only = cert.is_some() && payload_size < 8;
    let payload = payload_bytes(bytes, end, overlay_end, cert_start, cert_end);
    let note = if authenticode_only {
        "The tail is the Authenticode certificate table."
    } else if overlap > 0 && payload_size > 0 {
        "The tail contains a certificate table and extra bytes."
    } else {
        "Bytes after the last section are not the certificate table."
    };
    Overlay {
        present: true,
        offset: end,
        size: tail.len() as u64,
        entropy: crate::pe::sections::shannon_entropy(tail).unwrap_or(0.0),
        preview_hex: hex_preview(tail, 64),
        authenticode_only,
        payload_size,
        payload_entropy: crate::pe::sections::shannon_entropy(payload).unwrap_or(0.0),
        note: note.to_string(),
    }
}

fn payload_bytes(bytes: &[u8], start: u64, end: u64, cert_start: u64, cert_end: u64) -> &[u8] {
    if cert_end <= cert_start {
        return bytes.get(start as usize..end as usize).unwrap_or(&[]);
    }
    if start < cert_start {
        return bytes
            .get(start as usize..(cert_start.min(end)) as usize)
            .unwrap_or(&[]);
    }
    if end > cert_end {
        return bytes
            .get((cert_end.max(start)) as usize..end as usize)
            .unwrap_or(&[]);
    }
    &[]
}

fn range_overlap(a0: u64, a1: u64, b0: u64, b1: u64) -> u64 {
    let start = a0.max(b0);
    let end = a1.min(b1);
    end.saturating_sub(start)
}

pub(crate) fn debug_info(pe: &goblin::pe::PE<'_>) -> DebugInfo {
    let Some(data) = &pe.debug_data else {
        return DebugInfo::default();
    };
    if let Some(info) = &data.codeview_pdb70_debug_info {
        return DebugInfo {
            pdb_path: nonempty_cstr(info.filename),
            guid: Some(format_guid(&info.signature)),
            age: Some(info.age),
        };
    }
    if let Some(info) = &data.codeview_pdb20_debug_info {
        return DebugInfo {
            pdb_path: nonempty_cstr(info.filename),
            guid: None,
            age: Some(info.age),
        };
    }
    DebugInfo::default()
}

pub(crate) fn clr_info(pe: &goblin::pe::PE<'_>) -> ClrInfo {
    let Some(data) = &pe.clr_data else {
        return ClrInfo::default();
    };
    let version = data.metadata_header.version.trim_matches('\0').trim();
    ClrInfo {
        present: true,
        version: (!version.is_empty()).then(|| version.to_string()),
        il_only: data.cor20_header.is_il_only(),
    }
}

pub(crate) fn delay_imports(
    bytes: &[u8],
    pe: &goblin::pe::PE<'_>,
    sections: &[Section],
) -> ImportTable {
    let Some(optional) = pe.header.optional_header else {
        return ImportTable::default();
    };
    let Some(dir) = optional
        .data_directories
        .get_delay_import_descriptor()
        .copied()
    else {
        return ImportTable::default();
    };
    if dir.virtual_address == 0 || dir.size < 32 {
        return ImportTable::default();
    }
    let Some(offset) = rva_to_offset(sections, dir.virtual_address) else {
        return ImportTable::default();
    };
    let mut dlls = Vec::new();
    let mut cursor = offset;
    let thunk = if pe.is_64 { 8 } else { 4 };
    for _ in 0..64 {
        let Some(desc) = bytes.get(cursor..cursor + 32) else {
            break;
        };
        if desc.iter().all(|byte| *byte == 0) {
            break;
        }
        let attributes = read_u32(desc, 0);
        let dll_rva = delay_rva(read_u32(desc, 4), attributes, pe.image_base);
        let int_rva = delay_rva(read_u32(desc, 16), attributes, pe.image_base);
        let name = dll_rva
            .and_then(|rva| cstr_at(bytes, sections, rva))
            .unwrap_or_else(|| "(unnamed)".to_string());
        let iat_rva = delay_rva(read_u32(desc, 12), attributes, pe.image_base);
        let functions = int_rva
            .map(|rva| read_thunks(bytes, sections, rva, iat_rva, thunk, pe.is_64, &name))
            .unwrap_or_default();
        dlls.push(ImportedDll { name, functions });
        cursor += 32;
    }
    ImportTable { dlls }
}

fn read_thunks(
    bytes: &[u8],
    sections: &[Section],
    int_rva: u32,
    iat_rva: Option<u32>,
    thunk: usize,
    is_64: bool,
    dll: &str,
) -> Vec<ImportedFunction> {
    let Some(mut offset) = rva_to_offset(sections, int_rva) else {
        return Vec::new();
    };
    let mut functions = Vec::new();
    for index in 0usize..4096 {
        let Some(raw) = bytes.get(offset..offset + thunk) else {
            break;
        };
        let value = if is_64 {
            u64::from_le_bytes(raw.try_into().unwrap_or([0; 8]))
        } else {
            u64::from(u32::from_le_bytes(raw[..4].try_into().unwrap_or([0; 4])))
        };
        if value == 0 {
            break;
        }
        let ordinal_flag = if is_64 {
            0x8000_0000_0000_0000
        } else {
            0x8000_0000
        };
        let (name, ordinal) = if value & ordinal_flag != 0 {
            (None, u16::try_from(value & 0xffff).ok())
        } else {
            let hint_rva = u32::try_from(value & 0xffff_ffff).unwrap_or(0);
            let symbol = rva_to_offset(sections, hint_rva.saturating_add(2))
                .and_then(|at| cstr_raw(bytes, at));
            (symbol, None)
        };
        let suspicious = name.as_deref().and_then(|symbol| {
            let mut hit = lookup(dll, symbol).copied()?;
            hit.mitre = mitre_technique(symbol);
            Some(hit)
        });
        let slot = iat_rva
            .unwrap_or(int_rva)
            .saturating_add(u32::try_from(index.saturating_mul(thunk)).unwrap_or(u32::MAX));
        let file_offset = rva_to_offset(sections, slot).and_then(|value| u32::try_from(value).ok());
        functions.push(ImportedFunction {
            name,
            ordinal,
            rva: slot,
            file_offset,
            suspicious,
        });
        offset += thunk;
    }
    functions
}

pub(crate) fn extra_findings(
    headers: &PeHeaders,
    sections: &[Section],
    entry: &EntryPoint,
    tls_info: &TlsInfo,
    overlay_info: &Overlay,
    clr: &ClrInfo,
    checksum: &super::hash::ChecksumInfo,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    if !tls_info.callbacks.is_empty() {
        let first = tls_info
            .callbacks
            .first()
            .and_then(|callback| callback.rva)
            .map(|rva| format!(" first RVA {rva:#x}"))
            .unwrap_or_default();
        findings.push(Finding {
            severity: Severity::Medium,
            rule: "tls-callback".to_string(),
            detail: format!(
                "{} TLS callback(s) run before the entry point.{first}",
                tls_info.callbacks.len()
            ),
        });
    }
    let skip_entry = entry.rva == 0 && headers.coff.is_dll;
    if !skip_entry && entry.section.is_none() {
        findings.push(Finding {
            severity: Severity::Medium,
            rule: "entry-point-out-of-range".to_string(),
            detail: format!("entry point {:#x} is not inside a section", entry.rva),
        });
    } else if !skip_entry && !entry.executable {
        findings.push(Finding {
            severity: Severity::Medium,
            rule: "entry-point-not-executable".to_string(),
            detail: format!(
                "entry point {:#x} is in {}, which is not executable",
                entry.rva,
                entry.section.as_deref().unwrap_or("a section")
            ),
        });
    }
    if entry.past_raw && entry.section.is_some() {
        findings.push(Finding {
            severity: Severity::Low,
            rule: "entry-point-beyond-raw".to_string(),
            detail: format!(
                "entry point {:#x} is past the raw bytes of {}",
                entry.rva,
                entry.section.as_deref().unwrap_or("its section")
            ),
        });
    }
    if checksum.stored != 0 && !checksum.matches {
        findings.push(Finding {
            severity: Severity::Low,
            rule: "checksum-mismatch".to_string(),
            detail: format!(
                "stored checksum {:#x} does not match computed {:#x}",
                checksum.stored, checksum.computed
            ),
        });
    }
    for (index, left) in sections.iter().enumerate() {
        for right in sections.iter().skip(index + 1) {
            if ranges_overlap(
                left.virtual_address,
                section_span(left),
                right.virtual_address,
                section_span(right),
            ) {
                findings.push(Finding {
                    severity: Severity::Medium,
                    rule: "section-overlap".to_string(),
                    detail: format!("virtual ranges of {} and {} overlap", left.name, right.name),
                });
            }
            if left.raw_size > 0
                && right.raw_size > 0
                && ranges_overlap(
                    left.raw_offset,
                    left.raw_size,
                    right.raw_offset,
                    right.raw_size,
                )
            {
                findings.push(Finding {
                    severity: Severity::Medium,
                    rule: "section-overlap".to_string(),
                    detail: format!("raw ranges of {} and {} overlap", left.name, right.name),
                });
            }
        }
    }
    for section in sections {
        let executable = section_executable(section);
        if executable && section.raw_size == 0 && section.virtual_size > 0 {
            findings.push(Finding {
                severity: Severity::Medium,
                rule: "executable-without-raw".to_string(),
                detail: format!(
                    "section {} is executable and has no bytes on disk",
                    section.name
                ),
            });
        } else if executable
            && section.raw_size > 0
            && section.virtual_size > section.raw_size.saturating_mul(8)
            && section.virtual_size.saturating_sub(section.raw_size) >= 0x1_0000
        {
            findings.push(Finding {
                severity: Severity::Low,
                rule: "virtual-size-gap".to_string(),
                detail: format!(
                    "section {} virtual size {:#x} is much larger than raw size {:#x}",
                    section.name, section.virtual_size, section.raw_size
                ),
            });
        }
    }
    let stamp = headers.coff.time_date_stamp;
    if stamp == 0 {
        findings.push(Finding {
            severity: Severity::Info,
            rule: "timestamp-zero".to_string(),
            detail: "COFF timestamp is zero".to_string(),
        });
    } else if u64::from(stamp) > unix_now().saturating_add(24 * 60 * 60) {
        findings.push(Finding {
            severity: Severity::Low,
            rule: "timestamp-future".to_string(),
            detail: format!("COFF timestamp {stamp:#x} is in the future"),
        });
    }
    let file_align = headers.optional.file_alignment;
    let section_align = headers.optional.section_alignment;
    if unusual_alignment(file_align, section_align) {
        findings.push(Finding {
            severity: Severity::Info,
            rule: "unusual-alignment".to_string(),
            detail: format!("file alignment {file_align:#x}, section alignment {section_align:#x}"),
        });
    }
    if overlay_info.present
        && !overlay_info.authenticode_only
        && overlay_info.payload_size >= 64
        && overlay_info.payload_entropy >= 7.2
    {
        findings.push(Finding {
            severity: Severity::Low,
            rule: "overlay-high-entropy".to_string(),
            detail: format!(
                "overlay payload is {} bytes at entropy {:.2}",
                overlay_info.payload_size, overlay_info.payload_entropy
            ),
        });
    }
    if clr.present {
        let version = clr.version.as_deref().unwrap_or("unknown runtime");
        findings.push(Finding {
            severity: Severity::Info,
            rule: "clr-assembly".to_string(),
            detail: format!(
                "CLR metadata is present ({version}). Native entry-point checks matter less."
            ),
        });
    }
    findings
}

fn section_executable(section: &Section) -> bool {
    section.permissions.execute || section.characteristics & SCN_CNT_CODE != 0
}

fn ranges_overlap(left: u32, left_span: u32, right: u32, right_span: u32) -> bool {
    if left_span == 0 || right_span == 0 {
        return false;
    }
    let left_end = left.saturating_add(left_span);
    let right_end = right.saturating_add(right_span);
    left < right_end && right < left_end
}

fn unusual_alignment(file_alignment: u32, section_alignment: u32) -> bool {
    if file_alignment == 0 || section_alignment == 0 {
        return true;
    }
    let file_ok = file_alignment.is_power_of_two() && (512..=65_536).contains(&file_alignment)
        || (section_alignment < 4096 && file_alignment == section_alignment);
    let section_ok = section_alignment.is_power_of_two() && section_alignment >= file_alignment;
    !file_ok || !section_ok
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

fn delay_rva(value: u32, attributes: u32, image_base: u64) -> Option<u32> {
    if value == 0 {
        return None;
    }
    if attributes & 1 == 0 {
        let va = u64::from(value);
        return (va >= image_base).then(|| u32::try_from(va - image_base).unwrap_or(0));
    }
    Some(value)
}

fn cstr_at(bytes: &[u8], sections: &[Section], rva: u32) -> Option<String> {
    cstr_raw(bytes, rva_to_offset(sections, rva)?)
}

fn cstr_raw(bytes: &[u8], offset: usize) -> Option<String> {
    let rest = bytes.get(offset..)?;
    let end = rest
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(rest.len().min(512));
    let text = String::from_utf8_lossy(&rest[..end.min(512)])
        .trim()
        .to_string();
    (!text.is_empty()).then_some(text)
}

fn nonempty_cstr(bytes: &[u8]) -> Option<String> {
    let end = bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(bytes.len());
    let text = String::from_utf8_lossy(&bytes[..end]).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn format_guid(bytes: &[u8; 16]) -> String {
    format!(
        "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u16::from_le_bytes([bytes[4], bytes[5]]),
        u16::from_le_bytes([bytes[6], bytes[7]]),
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    )
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .unwrap_or(0)
}
