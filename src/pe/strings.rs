use serde::Serialize;

use crate::Result;

pub const MIN_STRING_LENGTH: usize = 4;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
    Xor,
}

impl StringEncoding {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf16Le => "utf16",
            Self::Xor => "xor",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExtractedString {
    pub offset: usize,
    pub encoding: StringEncoding,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringOptions {
    pub min_length: usize,
    pub max_count: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StringScan {
    pub values: Vec<ExtractedString>,
    pub truncated: bool,
}

impl Default for StringOptions {
    fn default() -> Self {
        Self {
            min_length: MIN_STRING_LENGTH,
            max_count: None,
        }
    }
}

pub fn extract(bytes: &[u8], options: &StringOptions) -> Result<StringScan> {
    let min = options.min_length;
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if options.max_count.is_some_and(|max| out.len() >= max) {
            return Ok(StringScan {
                values: out,
                truncated: true,
            });
        }
        if let Some(chars) = utf16_run(bytes, index, min) {
            let end = index + chars * 2;
            out.push(ExtractedString {
                offset: index,
                encoding: StringEncoding::Utf16Le,
                value: decode_utf16(&bytes[index..end]),
                key: None,
            });
            index = end + 2;
            continue;
        }
        if let Some(len) = ascii_run(bytes, index, min) {
            out.push(ExtractedString {
                offset: index,
                encoding: StringEncoding::Ascii,
                value: String::from_utf8_lossy(&bytes[index..index + len]).into_owned(),
                key: None,
            });
            index += len + 1;
            continue;
        }
        index += 1;
    }
    let truncated = append_xor(bytes, options, &mut out);
    Ok(StringScan {
        values: out,
        truncated,
    })
}

const XOR_SCAN_CAP: usize = 1024 * 1024;
const XOR_MIN: usize = 8;
const XOR_MAX: usize = 64;

fn append_xor(bytes: &[u8], options: &StringOptions, out: &mut Vec<ExtractedString>) -> bool {
    let limit = bytes.len().min(XOR_SCAN_CAP);
    let min = options.min_length.max(XOR_MIN);
    let mut index = 0;
    let mut found = 0;
    while index + min <= limit && found < XOR_MAX {
        if options.max_count.is_some_and(|max| out.len() >= max) {
            return true;
        }
        if ascii_run(bytes, index, min).is_some() {
            index += 1;
            continue;
        }
        if let Some((len, key)) = xor_run(&bytes[..limit], index, min) {
            let value: String = bytes[index..index + len]
                .iter()
                .map(|byte| char::from(byte ^ key))
                .collect();
            out.push(ExtractedString {
                offset: index,
                encoding: StringEncoding::Xor,
                value,
                key: Some(key),
            });
            found += 1;
            index += len;
            continue;
        }
        index += 1;
    }
    false
}

fn xor_run(bytes: &[u8], start: usize, min: usize) -> Option<(usize, u8)> {
    let first = bytes[start];
    let mut best: Option<(usize, usize, u8)> = None;
    for plain in b'A'..=b'Z' {
        consider(bytes, start, min, first ^ plain, &mut best);
    }
    for plain in b'a'..=b'z' {
        consider(bytes, start, min, first ^ plain, &mut best);
    }
    best.map(|(_, len, key)| (len, key))
}

fn consider(
    bytes: &[u8],
    start: usize,
    min: usize,
    key: u8,
    best: &mut Option<(usize, usize, u8)>,
) {
    if key == 0 {
        return;
    }
    let mut len = 0;
    while start + len < bytes.len() && allowed(bytes[start + len] ^ key) {
        len += 1;
        if len == 160 {
            break;
        }
    }
    if len < min || !wordlike(&bytes[start..start + len], key) {
        return;
    }
    let letters = bytes[start..start + len]
        .iter()
        .filter(|byte| (*byte ^ key).is_ascii_alphabetic())
        .count();
    let better = best
        .is_none_or(|(have, have_len, _)| letters > have || (letters == have && len > have_len));
    if better {
        *best = Some((letters, len, key));
    }
}

fn allowed(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b' ' | b'.' | b':' | b'/' | b'\\' | b'_' | b'-')
}

fn wordlike(bytes: &[u8], key: u8) -> bool {
    let mut letters = 0;
    let mut vowel = false;
    let mut previous = None;
    let mut same = true;
    for byte in bytes {
        let plain = byte ^ key;
        if plain.is_ascii_alphabetic() {
            letters += 1;
        }
        if matches!(
            plain,
            b'a' | b'e' | b'i' | b'o' | b'u' | b'A' | b'E' | b'I' | b'O' | b'U'
        ) {
            vowel = true;
        }
        if previous.is_some_and(|item| item != plain) {
            same = false;
        }
        previous = Some(plain);
    }
    !same && vowel && letters >= 4
}

fn ascii_run(bytes: &[u8], start: usize, min: usize) -> Option<usize> {
    for (len, &byte) in bytes[start..].iter().enumerate() {
        if !(0x20..=0x7E).contains(&byte) {
            return (len >= min).then_some(len);
        }
    }
    None
}

fn utf16_run(bytes: &[u8], start: usize, min: usize) -> Option<usize> {
    if start + 1 >= bytes.len() || bytes[start + 1] != 0 || !(0x20..=0x7E).contains(&bytes[start]) {
        return None;
    }
    let mut chars = 0;
    let mut index = start;
    loop {
        if index + 1 >= bytes.len() {
            return None;
        }
        let unit = u16::from_le_bytes([bytes[index], bytes[index + 1]]);
        if !(0x20..=0x7E).contains(&unit) {
            return (chars >= min).then_some(chars);
        }
        chars += 1;
        index += 2;
    }
}

#[cfg(test)]
mod tests {
    use super::{StringOptions, extract};

    #[test]
    fn xor_ascii_is_recovered() {
        let plain = b"helloworld";
        let coded: Vec<u8> = plain.iter().map(|byte| byte ^ 0x80).collect();
        let scan = extract(&coded, &StringOptions::default()).expect("scan");
        let _ = &scan;
        let hit = scan
            .values
            .iter()
            .find(|item| item.value == "helloworld")
            .unwrap_or_else(|| panic!("{scan:?}"));
        assert_eq!(hit.key, Some(0x80));
    }
}

fn decode_utf16(bytes: &[u8]) -> String {
    let (chunks, _) = bytes.as_chunks::<2>();
    let units = chunks.iter().copied().map(u16::from_le_bytes);
    char::decode_utf16(units)
        .map(|unit| unit.unwrap_or('\u{FFFD}'))
        .collect()
}
