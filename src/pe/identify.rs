use serde::Serialize;

use crate::pe::imports::ImportTable;
use crate::pe::packer::Confidence;
use crate::pe::parser::PeHeaders;
use crate::pe::triage::{ClrInfo, RichHeaderInfo};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ToolchainHit {
    pub name: String,
    pub confidence: Confidence,
    pub indicators: Vec<String>,
}

pub fn toolchains(
    bytes: &[u8],
    headers: &PeHeaders,
    rich: Option<&RichHeaderInfo>,
    clr: &ClrInfo,
    imports: &ImportTable,
    delay_imports: &ImportTable,
) -> Vec<ToolchainHit> {
    let mut hits: Vec<ToolchainHit> = Vec::new();
    if clr.present {
        push(
            &mut hits,
            ".NET",
            Confidence::High,
            clr.version
                .as_ref()
                .map(|version| format!("CLR {version}"))
                .unwrap_or_else(|| "CLR directory".to_string()),
        );
    }
    let linker = headers.optional.major_linker_version;
    if linker > 0 {
        push(
            &mut hits,
            "MSVC",
            if rich.is_some() {
                Confidence::Medium
            } else {
                Confidence::Low
            },
            format!("linker {linker}.{}", headers.optional.minor_linker_version),
        );
    }
    for dll in import_names(imports).chain(import_names(delay_imports)) {
        let folded = dll.to_ascii_lowercase();
        if folded.contains("mscoree") {
            push(&mut hits, ".NET", Confidence::High, format!("import {dll}"));
        } else if folded.contains("libgcc") || folded.contains("mingw") {
            push(
                &mut hits,
                "MinGW",
                Confidence::High,
                format!("import {dll}"),
            );
        } else if folded == "vcruntime140.dll"
            || folded.starts_with("vcruntime")
            || folded == "ucrtbase.dll"
        {
            push(
                &mut hits,
                "MSVC",
                Confidence::Medium,
                format!("import {dll}"),
            );
        }
    }
    let window = &bytes[..bytes.len().min(4 * 1024 * 1024)];
    if contains(window, b"/rustc/") {
        push(
            &mut hits,
            "Rust",
            Confidence::High,
            "marker /rustc/".to_string(),
        );
    }
    if contains(window, b"Go buildinf") || contains(window, b"Go build ID") {
        push(
            &mut hits,
            "Go",
            Confidence::High,
            "marker Go build".to_string(),
        );
    }
    if contains(window, b"Borland") || contains(window, b"Embarcadero") {
        push(
            &mut hits,
            "Delphi",
            Confidence::Medium,
            "marker Borland".to_string(),
        );
    }
    hits
}

fn import_names(table: &ImportTable) -> impl Iterator<Item = &str> {
    table.dlls.iter().map(|dll| dll.name.as_str())
}

fn contains(bytes: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && bytes.windows(needle.len()).any(|window| window == needle)
}

fn push(hits: &mut Vec<ToolchainHit>, name: &str, confidence: Confidence, indicator: String) {
    if let Some(existing) = hits.iter_mut().find(|hit| hit.name == name) {
        if confidence > existing.confidence {
            existing.confidence = confidence;
        }
        if !existing.indicators.iter().any(|item| item == &indicator) {
            existing.indicators.push(indicator);
        }
        return;
    }
    hits.push(ToolchainHit {
        name: name.to_string(),
        confidence,
        indicators: vec![indicator],
    });
}
