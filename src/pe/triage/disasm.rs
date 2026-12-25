use iced_x86::{Decoder, DecoderOptions, Formatter, Instruction, NasmFormatter, OpKind, Register};

use super::hash::hex_preview;
use super::signals::DisasmLine;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisasmWindow {
    pub lines: Vec<DisasmLine>,
    pub truncated: bool,
}

pub fn disassemble_window(
    bytes: &[u8],
    va: u64,
    rva: u32,
    bitness: u32,
    limit: usize,
) -> DisasmWindow {
    let limit = limit.clamp(1, 4096);
    if bytes.is_empty() || !matches!(bitness, 16 | 32 | 64) {
        return DisasmWindow {
            lines: Vec::new(),
            truncated: false,
        };
    }

    let mut lines = Vec::new();
    let mut offset = 0usize;
    let mut formatter = NasmFormatter::new();
    let mut text = String::new();
    while offset < bytes.len() && lines.len() < limit {
        let ip = va.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
        let instruction =
            Decoder::with_ip(bitness, &bytes[offset..], ip, DecoderOptions::NONE).decode();
        let length = instruction.len();
        let fits = length > 0 && offset.saturating_add(length) <= bytes.len();
        let line_rva = rva.saturating_add(u32::try_from(offset).unwrap_or(u32::MAX));
        // An undecodable byte is emitted as `db` so the sweep continues.
        if !fits || instruction.is_invalid() {
            let byte = bytes[offset];
            lines.push(DisasmLine {
                rva: line_rva,
                bytes: format!("{byte:02x}"),
                text: format!("db 0x{byte:02x}"),
            });
            offset += 1;
            continue;
        }
        text.clear();
        formatter.format(&instruction, &mut text);
        let raw = &bytes[offset..offset + length];
        lines.push(DisasmLine {
            rva: line_rva,
            bytes: hex_preview(raw, raw.len()),
            text: text.clone(),
        });
        offset += length;
    }

    DisasmWindow {
        truncated: offset < bytes.len(),
        lines,
    }
}

const USE_BYTE_CAP: usize = 1_048_576;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeUse {
    pub rva: u32,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeUses {
    pub sites: Vec<CodeUse>,
    pub truncated: bool,
}

#[must_use]
pub fn code_uses(
    bytes: &[u8],
    va: u64,
    rva: u32,
    bitness: u32,
    target_va: u64,
    limit: usize,
) -> CodeUses {
    let limit = limit.clamp(1, 64);
    if bytes.is_empty() || !matches!(bitness, 16 | 32 | 64) {
        return CodeUses {
            sites: Vec::new(),
            truncated: false,
        };
    }

    let scan_len = bytes.len().min(USE_BYTE_CAP);
    let scan = &bytes[..scan_len];
    let mut sites = Vec::new();
    let mut offset = 0usize;
    let mut formatter = NasmFormatter::new();
    let mut text = String::new();
    while offset < scan.len() && sites.len() < limit {
        let ip = va.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
        let instruction =
            Decoder::with_ip(bitness, &scan[offset..], ip, DecoderOptions::NONE).decode();
        let length = instruction.len();
        let fits = length > 0 && offset.saturating_add(length) <= scan.len();
        let line_rva = rva.saturating_add(u32::try_from(offset).unwrap_or(u32::MAX));
        if !fits || instruction.is_invalid() {
            offset += 1;
            continue;
        }
        if refers_to(&instruction, target_va) {
            text.clear();
            formatter.format(&instruction, &mut text);
            sites.push(CodeUse {
                rva: line_rva,
                text: text.clone(),
            });
        }
        offset += length;
    }

    CodeUses {
        truncated: offset < bytes.len(),
        sites,
    }
}

fn refers_to(instruction: &Instruction, target: u64) -> bool {
    if instruction.is_ip_rel_memory_operand() && instruction.ip_rel_memory_address() == target {
        return true;
    }
    for operand in 0..instruction.op_count() {
        let Ok(kind) = instruction.try_op_kind(operand) else {
            continue;
        };
        match kind {
            OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
                if instruction.near_branch_target() == target =>
            {
                return true;
            }
            OpKind::Memory
                if !instruction.is_ip_rel_memory_operand()
                    && instruction.memory_base() == Register::None
                    && instruction.memory_index() == Register::None
                    && instruction.memory_displacement64() == target =>
            {
                return true;
            }
            _ => {
                if instruction.try_immediate(operand).ok() == Some(target) {
                    return true;
                }
            }
        }
    }
    false
}
