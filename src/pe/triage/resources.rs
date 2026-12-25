use std::collections::BTreeMap;

use serde::Serialize;

use super::hash::{hex_preview, rva_to_offset};
use crate::pe::sections::{self, Section};

const MAX_NODES: usize = 128;
const PREVIEW: usize = 64;
const MANIFEST_CAP: usize = 16 * 1024;
const ICON_CAP: usize = 48 * 1024;
const TEXT_CAP: usize = 240;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct VersionStrings {
    pub file_version: Option<String>,
    pub product_version: Option<String>,
    pub company_name: Option<String>,
    pub file_description: Option<String>,
    pub product_name: Option<String>,
    pub original_filename: Option<String>,
    pub internal_name: Option<String>,
    pub legal_copyright: Option<String>,
}

impl VersionStrings {
    fn is_empty(&self) -> bool {
        self.file_version.is_none()
            && self.product_version.is_none()
            && self.company_name.is_none()
            && self.file_description.is_none()
            && self.product_name.is_none()
            && self.original_filename.is_none()
            && self.internal_name.is_none()
            && self.legal_copyright.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ResourceNode {
    pub path: String,
    pub type_name: String,
    pub name: String,
    pub language: Option<u32>,
    pub rva: u32,
    pub file_offset: Option<u32>,
    pub size: u32,
    pub entropy: f64,
    pub kind: String,
    pub preview_hex: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Default)]
pub struct Resources {
    pub present: bool,
    pub count: u32,
    pub truncated: bool,
    pub version: Option<VersionStrings>,
    pub manifest: Option<String>,
    pub nodes: Vec<ResourceNode>,
}

pub(crate) fn resources(bytes: &[u8], pe: &goblin::pe::PE<'_>, sections: &[Section]) -> Resources {
    let mut out = Resources::default();
    if let Some(data) = &pe.resource_data {
        out.version = data.version_info.as_ref().and_then(version_strings);
        out.manifest = data.manifest_data.as_ref().and_then(|manifest| {
            let text = String::from_utf8_lossy(manifest.data)
                .trim_matches('\0')
                .trim()
                .to_string();
            (!text.is_empty()).then(|| clip(&text, MANIFEST_CAP))
        });
    }
    let Some(directory) = resource_directory(pe) else {
        return out;
    };
    let Some(slice) = resource_slice(bytes, sections, directory.0, directory.1) else {
        out.present = out.version.is_some() || out.manifest.is_some();
        return out;
    };
    let mut leaves = Vec::new();
    let mut icons: BTreeMap<u16, Vec<u8>> = BTreeMap::new();
    let mut groups: Vec<(usize, Vec<u8>)> = Vec::new();
    walk(
        slice,
        bytes,
        sections,
        0,
        0,
        None,
        None,
        None,
        &mut leaves,
        &mut icons,
        &mut groups,
        &mut out.truncated,
    );
    attach_icons(&mut leaves, &icons, &groups);
    out.count = u32::try_from(leaves.len()).unwrap_or(u32::MAX);
    out.present = out.count > 0 || out.version.is_some() || out.manifest.is_some();
    out.nodes = leaves;
    out
}

fn version_strings(info: &goblin::pe::resource::VersionInfo<'_>) -> Option<VersionStrings> {
    let strings = &info.string_info;
    let fixed_file = info
        .fixed_info
        .map(|fixed| dotted(fixed.file_version_ms, fixed.file_version_ls));
    let fixed_product = info
        .fixed_info
        .map(|fixed| dotted(fixed.product_version_ms, fixed.product_version_ls));
    let version = VersionStrings {
        file_version: clip_opt(strings.file_version().or(fixed_file)),
        product_version: clip_opt(strings.product_version().or(fixed_product)),
        company_name: clip_opt(strings.company_name()),
        file_description: clip_opt(strings.file_description()),
        product_name: clip_opt(strings.product_name()),
        original_filename: clip_opt(strings.original_filename()),
        internal_name: clip_opt(strings.internal_name()),
        legal_copyright: clip_opt(strings.legal_copyright()),
    };
    (!version.is_empty()).then_some(version)
}

fn dotted(ms: u32, ls: u32) -> String {
    format!("{}.{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16, ls & 0xffff)
}

fn clip_opt(value: Option<String>) -> Option<String> {
    value
        .map(|text| clip(text.trim_matches('\0').trim(), 300))
        .filter(|text| !text.is_empty())
}

fn resource_directory(pe: &goblin::pe::PE<'_>) -> Option<(u32, u32)> {
    let dir = pe
        .header
        .optional_header?
        .data_directories
        .get_resource_table()
        .copied()?;
    (dir.virtual_address != 0 && dir.size != 0).then_some((dir.virtual_address, dir.size))
}

fn resource_slice<'a>(
    bytes: &'a [u8],
    sections: &[Section],
    rva: u32,
    size: u32,
) -> Option<&'a [u8]> {
    let offset = rva_to_offset(sections, rva)?;
    let available = bytes.len().saturating_sub(offset);
    let want = usize::try_from(size).unwrap_or(available).min(available);
    bytes.get(offset..offset + want)
}

#[allow(clippy::too_many_arguments)]
fn walk(
    resource: &[u8],
    file: &[u8],
    sections: &[Section],
    offset: usize,
    depth: u8,
    type_name: Option<String>,
    name: Option<String>,
    language: Option<u32>,
    leaves: &mut Vec<ResourceNode>,
    icons: &mut BTreeMap<u16, Vec<u8>>,
    groups: &mut Vec<(usize, Vec<u8>)>,
    truncated: &mut bool,
) {
    if leaves.len() >= MAX_NODES || depth > 3 || offset + 16 > resource.len() {
        *truncated = true;
        return;
    }
    let named = read_u16(resource, offset + 12);
    let ids = read_u16(resource, offset + 14);
    let count = usize::from(named).saturating_add(usize::from(ids));
    if count > 4096 {
        *truncated = true;
        return;
    }
    for index in 0..count {
        if leaves.len() >= MAX_NODES {
            *truncated = true;
            return;
        }
        let entry = offset + 16 + index * 8;
        if entry + 8 > resource.len() {
            *truncated = true;
            return;
        }
        let name_or_id = read_u32(resource, entry);
        let next = read_u32(resource, entry + 4);
        let label = entry_label(resource, name_or_id);
        let (type_name, name, language) = match depth {
            0 => (Some(label), None, None),
            1 => (type_name.clone(), Some(label), None),
            _ => (
                type_name.clone(),
                name.clone(),
                label.parse().ok().or(language),
            ),
        };
        let is_dir = next & 0x8000_0000 != 0;
        let child = (next & 0x7fff_ffff) as usize;
        if is_dir {
            if child == offset {
                *truncated = true;
                continue;
            }
            walk(
                resource,
                file,
                sections,
                child,
                depth + 1,
                type_name,
                name,
                language,
                leaves,
                icons,
                groups,
                truncated,
            );
            continue;
        }
        if child + 16 > resource.len() {
            *truncated = true;
            continue;
        }
        let rva = read_u32(resource, child);
        let size = read_u32(resource, child + 4);
        let data = leaf_bytes(file, sections, rva, size);
        let type_name = type_name.unwrap_or_else(|| "unknown".to_string());
        let name = name.unwrap_or_else(|| "unknown".to_string());
        let kind = kind_for(&type_name);
        let path = match language {
            Some(lang) => format!("{type_name}/{name}/{lang}"),
            None => format!("{type_name}/{name}"),
        };
        let entropy = sections::shannon_entropy(data).unwrap_or(0.0);
        let text = match kind {
            "manifest" | "rcdata" | "html" if printable(data) => {
                Some(clip(&String::from_utf8_lossy(data), TEXT_CAP))
            }
            _ => None,
        };
        let node_index = leaves.len();
        if kind == "icon"
            && data.len() <= ICON_CAP
            && let Ok(id) = name.parse::<u16>()
        {
            icons.insert(id, data.to_vec());
        }
        if kind == "group_icon" && data.len() <= 4096 {
            groups.push((node_index, data.to_vec()));
        }
        leaves.push(ResourceNode {
            path,
            type_name,
            name,
            language,
            rva,
            file_offset: rva_to_offset(sections, rva).and_then(|off| u32::try_from(off).ok()),
            size,
            entropy,
            kind: kind.to_string(),
            preview_hex: hex_preview(data, PREVIEW),
            text,
            image: None,
        });
    }
}

fn attach_icons(
    leaves: &mut [ResourceNode],
    icons: &BTreeMap<u16, Vec<u8>>,
    groups: &[(usize, Vec<u8>)],
) {
    let mut attached = 0usize;
    for (index, group) in groups {
        if attached >= 4 {
            break;
        }
        let Some(node) = leaves.get_mut(*index) else {
            continue;
        };
        let borrowed: BTreeMap<u16, &[u8]> = icons
            .iter()
            .map(|(id, bytes)| (*id, bytes.as_slice()))
            .collect();
        if let Some(ico) = build_ico(group, &borrowed) {
            node.image = Some(data_url("image/x-icon", &ico));
            attached += 1;
        }
    }
    if attached > 0 {
        return;
    }
    for node in leaves.iter_mut() {
        if attached >= 4 || node.kind != "icon" {
            continue;
        }
        let Some(id) = node.name.parse::<u16>().ok() else {
            continue;
        };
        let Some(bytes) = icons.get(&id) else {
            continue;
        };
        if bytes.starts_with(&[0x89, b'P', b'N', b'G']) {
            node.image = Some(data_url("image/png", bytes));
            attached += 1;
        }
    }
}

fn build_ico(group: &[u8], icons: &BTreeMap<u16, &[u8]>) -> Option<Vec<u8>> {
    if group.len() < 6 {
        return None;
    }
    let reserved = u16::from_le_bytes([group[0], group[1]]);
    let kind = u16::from_le_bytes([group[2], group[3]]);
    let count = usize::from(u16::from_le_bytes([group[4], group[5]]));
    if reserved != 0 || kind != 1 || count == 0 || count > 32 || group.len() < 6 + count * 14 {
        return None;
    }
    let mut images = Vec::with_capacity(count);
    for index in 0..count {
        let at = 6 + index * 14;
        let declared =
            u32::from_le_bytes([group[at + 8], group[at + 9], group[at + 10], group[at + 11]])
                as usize;
        let id = u16::from_le_bytes([group[at + 12], group[at + 13]]);
        let image = *icons.get(&id)?;
        let image = if declared > 0 && declared <= image.len() {
            &image[..declared]
        } else {
            image
        };
        images.push((&group[at..at + 8], image));
    }
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(count as u16).to_le_bytes());
    let mut cursor = 6 + count * 16;
    for (header, image) in &images {
        out.extend_from_slice(header);
        out.extend_from_slice(&(image.len() as u32).to_le_bytes());
        out.extend_from_slice(&(cursor as u32).to_le_bytes());
        cursor += image.len();
    }
    for (_, image) in &images {
        out.extend_from_slice(image);
    }
    (out.len() <= ICON_CAP).then_some(out)
}

fn leaf_bytes<'a>(file: &'a [u8], sections: &[Section], rva: u32, size: u32) -> &'a [u8] {
    let Some(offset) = rva_to_offset(sections, rva) else {
        return &[];
    };
    let available = file.len().saturating_sub(offset);
    let want = usize::try_from(size).unwrap_or(0).min(available);
    file.get(offset..offset + want).unwrap_or(&[])
}

fn entry_label(resource: &[u8], name_or_id: u32) -> String {
    if name_or_id & 0x8000_0000 == 0 {
        return type_name(name_or_id as u16);
    }
    let offset = (name_or_id & 0x7fff_ffff) as usize;
    utf16_name(resource, offset).unwrap_or_else(|| format!("name@{offset:#x}"))
}

fn utf16_name(resource: &[u8], offset: usize) -> Option<String> {
    let chars = usize::from(read_u16(resource, offset));
    let start = offset.checked_add(2)?;
    let end = start.checked_add(chars.checked_mul(2)?)?;
    let raw = resource.get(start..end)?;
    let units: Vec<u16> = raw
        .as_chunks::<2>()
        .0
        .iter()
        .map(|chunk| u16::from_le_bytes(*chunk))
        .collect();
    String::from_utf16(&units).ok()
}

fn type_name(id: u16) -> String {
    match id {
        1 => "cursor",
        2 => "bitmap",
        3 => "icon",
        4 => "menu",
        5 => "dialog",
        6 => "string",
        7 => "fontdir",
        8 => "font",
        9 => "accelerator",
        10 => "rcdata",
        11 => "messagetable",
        12 => "group_cursor",
        14 => "group_icon",
        16 => "version",
        23 => "html",
        24 => "manifest",
        other if other > 0 => return format!("type_{other}"),
        _ => return format!("id_{id}"),
    }
    .to_string()
}

fn kind_for(type_name: &str) -> &'static str {
    match type_name {
        "version" => "version",
        "manifest" => "manifest",
        "icon" => "icon",
        "group_icon" => "group_icon",
        "rcdata" => "rcdata",
        "html" => "html",
        _ => "other",
    }
}

fn printable(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let sample = &bytes[..bytes.len().min(64)];
    let ok = sample
        .iter()
        .filter(|byte| matches!(byte, 0x09 | 0x0a | 0x0d | 0x20..=0x7e))
        .count();
    ok * 5 >= sample.len() * 4
}

fn data_url(mime: &str, bytes: &[u8]) -> String {
    format!("data:{mime};base64,{}", base64(bytes))
}

fn base64(bytes: &[u8]) -> String {
    const TABLE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= bytes.len() {
        let chunk = u32::from_be_bytes([0, bytes[index], bytes[index + 1], bytes[index + 2]]);
        for shift in [18, 12, 6, 0] {
            out.push(TABLE[((chunk >> shift) & 0x3f) as usize] as char);
        }
        index += 3;
    }
    let rest = bytes.len() - index;
    if rest == 1 {
        let chunk = u32::from(bytes[index]) << 16;
        out.push(TABLE[((chunk >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((chunk >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let chunk = (u32::from(bytes[index]) << 16) | (u32::from(bytes[index + 1]) << 8);
        out.push(TABLE[((chunk >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((chunk >> 12) & 0x3f) as usize] as char);
        out.push(TABLE[((chunk >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max).collect();
    out.push('…');
    out
}

fn read_u16(bytes: &[u8], offset: usize) -> u16 {
    bytes
        .get(offset..offset + 2)
        .map(|chunk| u16::from_le_bytes([chunk[0], chunk[1]]))
        .unwrap_or(0)
}

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    bytes
        .get(offset..offset + 4)
        .map(|chunk| u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]))
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pe::sections::{SCN_MEM_READ, SectionPerms};

    #[test]
    fn walker_reads_an_rcdata_leaf() {
        let mut resource = vec![0u8; 0x60];
        resource[12..14].copy_from_slice(&0u16.to_le_bytes());
        resource[14..16].copy_from_slice(&1u16.to_le_bytes());
        resource[16..20].copy_from_slice(&10u32.to_le_bytes());
        resource[20..24].copy_from_slice(&(0x8000_0000u32 | 0x18).to_le_bytes());
        resource[0x18 + 14..0x18 + 16].copy_from_slice(&1u16.to_le_bytes());
        resource[0x28..0x2c].copy_from_slice(&1u32.to_le_bytes());
        resource[0x2c..0x30].copy_from_slice(&(0x8000_0000u32 | 0x30).to_le_bytes());
        resource[0x30 + 14..0x30 + 16].copy_from_slice(&1u16.to_le_bytes());
        resource[0x40..0x44].copy_from_slice(&0x409u32.to_le_bytes());
        resource[0x44..0x48].copy_from_slice(&0x48u32.to_le_bytes());
        resource[0x48..0x4c].copy_from_slice(&0x1000u32.to_le_bytes());
        resource[0x4c..0x50].copy_from_slice(&5u32.to_le_bytes());

        let mut file = vec![0u8; 0x400];
        file[0x200..0x205].copy_from_slice(b"HELLO");
        let section = Section {
            name: ".rsrc".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_offset: 0x200,
            raw_size: 0x200,
            characteristics: SCN_MEM_READ,
            permissions: SectionPerms::from_characteristics(SCN_MEM_READ),
            entropy: 0.0,
        };
        let mut leaves = Vec::new();
        let mut icons = BTreeMap::new();
        let mut groups = Vec::new();
        let mut truncated = false;
        walk(
            &resource,
            &file,
            &[section],
            0,
            0,
            None,
            None,
            None,
            &mut leaves,
            &mut icons,
            &mut groups,
            &mut truncated,
        );
        assert!(!truncated);
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].kind, "rcdata");
        assert_eq!(leaves[0].text.as_deref(), Some("HELLO"));
        assert_eq!(leaves[0].file_offset, Some(0x200));
    }
}
