use owo_colors::{OwoColorize, Stream, Style};
use serde::Serialize;

use crate::Result;
use crate::pe::Severity;
use crate::pe::identify::ToolchainHit;
use crate::pe::imports::{Capability, ExportedSymbol, ImportTable};
use crate::pe::iocs::IocSet;
use crate::pe::packer::PackerHit;
use crate::pe::parser::{DOS_MAGIC, PeHeaders};
use crate::pe::sections::Section;
use crate::pe::strings::ExtractedString;
use crate::pe::triage::{
    ChecksumInfo, ClrInfo, DebugInfo, EntryPoint, Overlay, RelocationInfo, Resources,
    RichHeaderInfo, SignatureInfo, TlsInfo,
};

pub const SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub severity: Severity,
    pub rule: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Report {
    pub schema_version: u32,
    pub file_name: String,
    pub size: u64,
    pub md5: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub imphash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rich: Option<RichHeaderInfo>,
    pub entry_point: EntryPoint,
    pub tls: TlsInfo,
    pub resources: Resources,
    pub signature: SignatureInfo,
    pub overlay: Overlay,
    pub debug: DebugInfo,
    pub clr: ClrInfo,
    pub delay_imports: ImportTable,
    pub checksum: ChecksumInfo,
    pub headers: PeHeaders,
    pub sections: Vec<Section>,
    pub imports: ImportTable,
    pub exports: Vec<ExportedSymbol>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strings: Option<Vec<ExtractedString>>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub strings_truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub iocs: Option<IocSet>,
    pub packers: Vec<PackerHit>,
    pub toolchains: Vec<ToolchainHit>,
    pub relocations: RelocationInfo,
    pub capabilities: Vec<Capability>,
    pub findings: Vec<Finding>,
}

#[must_use]
pub fn render_text(report: &Report) -> String {
    let mut out = String::new();
    push_line(&mut out, paint_title("StaticRust"));
    push_line(&mut out, format!("schema: {}", report.schema_version));
    push_line(&mut out, format!("file: {}", report.file_name));
    push_line(&mut out, format!("size: {} bytes", report.size));
    push_line(&mut out, format!("md5: {}", report.md5));
    push_line(&mut out, format!("sha256: {}", report.sha256));
    push_line(
        &mut out,
        format!("imphash: {}", report.imphash.as_deref().unwrap_or("(none)")),
    );
    push_line(
        &mut out,
        format!(
            "rich: {}",
            report
                .rich
                .as_ref()
                .map(|rich| format!("{} ({} entries)", rich.hash, rich.entries))
                .unwrap_or_else(|| "(none)".to_string())
        ),
    );

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("headers"));
    let headers = &report.headers;
    push_line(
        &mut out,
        format!("  dos_magic: {}", dos_magic(headers.dos.e_magic)),
    );
    push_line(&mut out, format!("  e_lfanew: {:#x}", headers.dos.e_lfanew));
    push_line(
        &mut out,
        format!("  pe_signature: {:#010x}", headers.signature),
    );
    push_line(
        &mut out,
        format!("  kind: {}", headers.optional.kind.as_str()),
    );
    push_line(
        &mut out,
        format!(
            "  machine: {} ({:#06x})",
            headers.coff.machine_name, headers.coff.machine
        ),
    );
    push_line(
        &mut out,
        format!(
            "  subsystem: {} ({})",
            headers.optional.subsystem_name, headers.optional.subsystem
        ),
    );
    push_line(
        &mut out,
        format!("  sections: {}", headers.coff.number_of_sections),
    );
    push_line(
        &mut out,
        format!(
            "  timestamp: {:#010x} (unix seconds)",
            headers.coff.time_date_stamp
        ),
    );
    push_line(
        &mut out,
        format!(
            "  entry_point: {:#010x}",
            headers.optional.address_of_entry_point
        ),
    );
    push_line(
        &mut out,
        format!("  image_base: {:#018x}", headers.optional.image_base),
    );
    let mitigations = headers.optional.mitigations;
    push_line(&mut out, format!("  aslr: {}", yes_no(mitigations.aslr)));
    push_line(&mut out, format!("  dep: {}", yes_no(mitigations.dep)));
    push_line(&mut out, format!("  cfg: {}", yes_no(mitigations.cfg)));
    push_line(
        &mut out,
        format!(
            "  characteristics: dll={} executable={}",
            yes_no(headers.coff.is_dll),
            yes_no(headers.coff.is_executable)
        ),
    );

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("sections"));
    if report.sections.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        push_line(
            &mut out,
            "  name       vaddr      vsize      raw_size   raw_ptr    entropy  perms",
        );
        for section in &report.sections {
            push_line(
                &mut out,
                format!(
                    "  {:<10} {:#010x} {:#010x} {:#010x} {:#010x} {:<8} {}",
                    section.name,
                    section.virtual_address,
                    section.virtual_size,
                    section.raw_size,
                    section.raw_offset,
                    format!("{:.2}", section.entropy),
                    section.permissions.label()
                ),
            );
        }
    }

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("imports"));
    if report.imports.dlls.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        for dll in &report.imports.dlls {
            push_line(&mut out, format!("  {}", dll.name));
            for function in &dll.functions {
                let name = function.name.as_deref().unwrap_or("(ordinal)");
                let ordinal = function
                    .ordinal
                    .map(|value| format!("ordinal={value}"))
                    .unwrap_or_else(|| "ordinal=?".to_string());
                let mark = function
                    .suspicious
                    .as_ref()
                    .map_or_else(String::new, |hit| {
                        format!("  {}  {}", paint_severity(hit.severity), hit.reason)
                    });
                push_line(&mut out, format!("    {name}  {ordinal}{mark}"));
            }
        }
    }

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("exports"));
    if report.exports.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        for symbol in &report.exports {
            let name = symbol.name.as_deref().unwrap_or("(ordinal)");
            push_line(
                &mut out,
                format!(
                    "  {name}  ordinal={}  rva={:#010x}",
                    symbol.ordinal, symbol.rva
                ),
            );
        }
    }

    if let Some(strings) = &report.strings {
        push_line(&mut out, String::new());
        push_line(&mut out, paint_title("strings"));
        if report.strings_truncated {
            push_line(
                &mut out,
                "  list stopped at the cap; later text was not kept",
            );
        }
        if strings.is_empty() {
            push_line(&mut out, "  (none)");
        } else {
            for item in strings {
                push_line(
                    &mut out,
                    format!(
                        "  {:#010x}  {:<6}  {}",
                        item.offset,
                        item.encoding.as_str(),
                        item.value
                    ),
                );
            }
        }
    }

    if let Some(iocs) = &report.iocs {
        push_line(&mut out, String::new());
        push_line(&mut out, paint_title("iocs"));
        if iocs.is_empty() {
            push_line(&mut out, "  (none)");
        } else {
            push_ioc_list(&mut out, "urls", &iocs.urls);
            push_ioc_list(&mut out, "ips", &iocs.ips);
            push_ioc_list(&mut out, "domains", &iocs.domains);
            push_ioc_list(&mut out, "registry_keys", &iocs.registry_keys);
            push_ioc_list(&mut out, "mutexes", &iocs.mutexes);
            push_ioc_list(&mut out, "keywords", &iocs.keywords);
            push_ioc_list(&mut out, "executables", &iocs.executables);
        }
    }

    push_triage(&mut out, report);

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("toolchains"));
    if report.toolchains.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        for hit in &report.toolchains {
            push_line(
                &mut out,
                format!(
                    "  {}  confidence={}  {}",
                    hit.name,
                    hit.confidence.as_str(),
                    hit.indicators.join(", ")
                ),
            );
        }
    }

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("relocations"));
    push_line(
        &mut out,
        format!(
            "  present: {}  blocks: {}  entries: {}",
            yes_no(report.relocations.present),
            report.relocations.blocks,
            report.relocations.entries
        ),
    );

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("capabilities"));
    if report.capabilities.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        for item in &report.capabilities {
            push_line(
                &mut out,
                format!(
                    "  {}  count={}  {}",
                    item.name,
                    item.count,
                    item.examples.join(", ")
                ),
            );
        }
    }

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("packers"));
    if report.packers.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        for hit in &report.packers {
            push_line(
                &mut out,
                format!(
                    "  {}  confidence={}  {}",
                    hit.family.as_str(),
                    hit.confidence.as_str(),
                    hit.indicators.join(", ")
                ),
            );
        }
    }

    push_line(&mut out, String::new());
    push_line(&mut out, paint_title("findings"));
    if report.findings.is_empty() {
        push_line(&mut out, "  (none)");
    } else {
        for finding in &report.findings {
            push_line(
                &mut out,
                format!(
                    "  {}  {}  {}",
                    paint_severity(finding.severity),
                    finding.rule,
                    finding.detail
                ),
            );
        }
    }

    out
}

pub fn render_json(report: &Report) -> Result<String> {
    Ok(serde_json::to_string_pretty(report)?)
}

fn push_triage(out: &mut String, report: &Report) {
    push_line(out, String::new());
    push_line(out, paint_title("entry point"));
    let entry = &report.entry_point;
    push_line(
        out,
        format!(
            "  rva: {:#010x}  section: {}  executable: {}  past_raw: {}",
            entry.rva,
            entry.section.as_deref().unwrap_or("(none)"),
            yes_no(entry.executable),
            yes_no(entry.past_raw)
        ),
    );
    if let Some(note) = &entry.note {
        push_line(out, format!("  note: {note}"));
    }
    for line in &entry.instructions {
        push_line(
            out,
            format!("  {:#010x}  {:<24} {}", line.rva, line.bytes, line.text),
        );
    }

    push_line(out, String::new());
    push_line(out, paint_title("signature"));
    push_line(
        out,
        format!(
            "  present: {}  signer: {}  certificates: {}  self_signed: {}",
            yes_no(report.signature.present),
            report.signature.signer.as_deref().unwrap_or("(none)"),
            report.signature.certificate_count,
            yes_no(report.signature.self_signed)
        ),
    );
    push_line(out, format!("  {}", report.signature.note));

    push_line(out, String::new());
    push_line(out, paint_title("overlay"));
    if report.overlay.present {
        push_line(
            out,
            format!(
                "  offset: {:#x}  size: {}  entropy: {:.2}  payload: {}",
                report.overlay.offset,
                report.overlay.size,
                report.overlay.entropy,
                report.overlay.payload_size
            ),
        );
    }
    push_line(out, format!("  {}", report.overlay.note));

    push_line(out, String::new());
    push_line(out, paint_title("tls"));
    if report.tls.callbacks.is_empty() {
        push_line(
            out,
            format!(
                "  callbacks: (none)  directory: {}",
                yes_no(report.tls.present)
            ),
        );
    } else {
        for callback in &report.tls.callbacks {
            push_line(
                out,
                format!(
                    "  va: {:#x}  rva: {}  section: {}",
                    callback.va,
                    callback
                        .rva
                        .map(|rva| format!("{rva:#x}"))
                        .unwrap_or_else(|| "(none)".to_string()),
                    callback.section.as_deref().unwrap_or("(none)")
                ),
            );
        }
    }

    push_line(out, String::new());
    push_line(out, paint_title("resources"));
    if let Some(version) = &report.resources.version {
        if let Some(file_version) = &version.file_version {
            push_line(out, format!("  file_version: {file_version}"));
        }
        if let Some(company) = &version.company_name {
            push_line(out, format!("  company: {company}"));
        }
        if let Some(description) = &version.file_description {
            push_line(out, format!("  description: {description}"));
        }
    }
    push_line(
        out,
        format!(
            "  leaves: {}  manifest: {}",
            report.resources.count,
            yes_no(report.resources.manifest.is_some())
        ),
    );

    if !report.delay_imports.dlls.is_empty() {
        push_line(out, String::new());
        push_line(out, paint_title("delay imports"));
        for dll in &report.delay_imports.dlls {
            let names: Vec<&str> = dll
                .functions
                .iter()
                .map(|function| function.name.as_deref().unwrap_or("(ordinal)"))
                .collect();
            push_line(out, format!("  {}: {}", dll.name, names.join(", ")));
        }
    }

    if report.debug.pdb_path.is_some() || report.clr.present {
        push_line(out, String::new());
        push_line(out, paint_title("debug"));
        if let Some(path) = &report.debug.pdb_path {
            push_line(out, format!("  pdb: {path}"));
        }
        if report.clr.present {
            push_line(
                out,
                format!(
                    "  clr: {}  il_only: {}",
                    report.clr.version.as_deref().unwrap_or("yes"),
                    yes_no(report.clr.il_only)
                ),
            );
        }
    }

    let checksum = report.checksum;
    push_line(out, String::new());
    push_line(out, paint_title("checksum"));
    push_line(
        out,
        format!(
            "  stored: {:#x}  computed: {:#x}  matches: {}",
            checksum.stored,
            checksum.computed,
            yes_no(checksum.matches)
        ),
    );
}

fn push_ioc_list(out: &mut String, label: &str, values: &[String]) {
    if values.is_empty() {
        return;
    }
    push_line(out, format!("  {label}: {}", values.join(", ")));
}

fn push_line(out: &mut String, line: impl AsRef<str>) {
    out.push_str(line.as_ref());
    out.push('\n');
}

fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

fn dos_magic(magic: u16) -> String {
    if magic == DOS_MAGIC {
        "MZ".to_string()
    } else {
        format!("{magic:#06x}")
    }
}

fn paint_title(text: &str) -> String {
    text.if_supports_color(Stream::Stdout, |text| text.bold())
        .to_string()
}

fn paint_severity(severity: Severity) -> String {
    let label = severity.as_str();
    match severity {
        Severity::Info => label
            .if_supports_color(Stream::Stdout, |text| text.white())
            .to_string(),
        Severity::Low => label
            .if_supports_color(Stream::Stdout, |text| text.cyan())
            .to_string(),
        Severity::Medium => label
            .if_supports_color(Stream::Stdout, |text| text.yellow())
            .to_string(),
        Severity::High => label
            .if_supports_color(Stream::Stdout, |text| text.style(Style::new().red().bold()))
            .to_string(),
    }
}
