use serde::Serialize;

use super::sections::Section;
use crate::Result;

pub const EXECUTABLE_SECTION_ENTROPY_SUSPICIOUS: f64 = 6.7;
pub const EXECUTABLE_SECTION_ENTROPY_PACKED: f64 = 7.2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PackerFamily {
    Upx,
    Themida,
    VmProtect,
    Enigma,
    Aspack,
    Mpress,
    Petite,
    Nspack,
    PeCompact,
    Fsg,
    Mew,
}

impl PackerFamily {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Upx => "upx",
            Self::Themida => "themida",
            Self::VmProtect => "vmprotect",
            Self::Enigma => "enigma",
            Self::Aspack => "aspack",
            Self::Mpress => "mpress",
            Self::Petite => "petite",
            Self::Nspack => "nspack",
            Self::PeCompact => "pecompact",
            Self::Fsg => "fsg",
            Self::Mew => "mew",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

impl Confidence {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SectionNameHit {
    pub family: PackerFamily,
    pub confidence: Confidence,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackerHit {
    pub family: PackerFamily,
    pub confidence: Confidence,
    pub indicators: Vec<String>,
}

const SECTION_NAMES: &[(&str, PackerFamily, Confidence)] = &[
    ("UPX0", PackerFamily::Upx, Confidence::High),
    ("UPX1", PackerFamily::Upx, Confidence::High),
    ("UPX2", PackerFamily::Upx, Confidence::High),
    ("UPX!", PackerFamily::Upx, Confidence::High),
    (".themida", PackerFamily::Themida, Confidence::High),
    ("themida", PackerFamily::Themida, Confidence::High),
    (".vmp0", PackerFamily::VmProtect, Confidence::High),
    (".vmp1", PackerFamily::VmProtect, Confidence::High),
    (".vmp2", PackerFamily::VmProtect, Confidence::High),
    ("vmp0", PackerFamily::VmProtect, Confidence::High),
    ("vmp1", PackerFamily::VmProtect, Confidence::High),
    (".enigma1", PackerFamily::Enigma, Confidence::High),
    (".enigma2", PackerFamily::Enigma, Confidence::High),
    (".aspack", PackerFamily::Aspack, Confidence::High),
    (".adata", PackerFamily::Aspack, Confidence::Low),
    (".MPRESS1", PackerFamily::Mpress, Confidence::High),
    (".MPRESS2", PackerFamily::Mpress, Confidence::High),
    (".petite", PackerFamily::Petite, Confidence::High),
    (".nsp0", PackerFamily::Nspack, Confidence::High),
    (".nsp1", PackerFamily::Nspack, Confidence::High),
    ("pec1", PackerFamily::PeCompact, Confidence::High),
    ("pec2", PackerFamily::PeCompact, Confidence::Medium),
    (".fsg", PackerFamily::Fsg, Confidence::High),
    ("MEW", PackerFamily::Mew, Confidence::Medium),
];

#[must_use]
pub fn match_section_name(name: &str) -> Option<SectionNameHit> {
    let trimmed = name.trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    SECTION_NAMES
        .iter()
        .find(|(candidate, _, _)| candidate.eq_ignore_ascii_case(trimmed))
        .map(|(_, family, confidence)| SectionNameHit {
            family: *family,
            confidence: *confidence,
        })
}

const MARKERS: &[(&[u8], PackerFamily, Confidence)] = &[
    (b"UPX!", PackerFamily::Upx, Confidence::High),
    (b"ASPack", PackerFamily::Aspack, Confidence::High),
    (b"VMProtect", PackerFamily::VmProtect, Confidence::High),
    (b"Themida", PackerFamily::Themida, Confidence::Medium),
    (b".MPRESS", PackerFamily::Mpress, Confidence::High),
    (b"PECompact", PackerFamily::PeCompact, Confidence::Medium),
];

pub fn detect(bytes: &[u8], sections: &[Section]) -> Result<Vec<PackerHit>> {
    let mut hits: Vec<PackerHit> = Vec::new();
    for section in sections {
        let Some(matched) = match_section_name(&section.name) else {
            continue;
        };
        merge(
            &mut hits,
            matched.family,
            matched.confidence,
            format!("section {}", section.name),
        );
    }
    let window = &bytes[..bytes.len().min(4 * 1024 * 1024)];
    for (marker, family, confidence) in MARKERS {
        if marker.len() <= window.len()
            && window.windows(marker.len()).any(|slice| slice == *marker)
        {
            let label = String::from_utf8_lossy(marker);
            merge(&mut hits, *family, *confidence, format!("marker {label}"));
        }
    }
    Ok(hits)
}

fn merge(
    hits: &mut Vec<PackerHit>,
    family: PackerFamily,
    confidence: Confidence,
    indicator: String,
) {
    if let Some(existing) = hits.iter_mut().find(|hit| hit.family == family) {
        if confidence > existing.confidence {
            existing.confidence = confidence;
        }
        if !existing.indicators.iter().any(|item| item == &indicator) {
            existing.indicators.push(indicator);
        }
        return;
    }
    hits.push(PackerHit {
        family,
        confidence,
        indicators: vec![indicator],
    });
}
