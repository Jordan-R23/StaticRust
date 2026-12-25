#![forbid(unsafe_code)]

mod error;
pub mod pe;
pub mod report;

pub use error::Error;

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InspectOptions {
    pub display_name: String,
    pub strings: bool,
    pub iocs: bool,
    pub max_strings: Option<usize>,
}

pub fn inspect(bytes: &[u8], options: &InspectOptions) -> Result<report::Report> {
    let headers = pe::parser::parse(bytes)?;
    let sections = pe::sections::inspect_sections(bytes)?;
    let (imports, exports) = pe::imports::inspect_imports(bytes)?;
    let scan = if options.strings || options.iocs {
        Some(pe::strings::extract(
            bytes,
            &pe::strings::StringOptions {
                max_count: options.max_strings,
                ..pe::strings::StringOptions::default()
            },
        )?)
    } else {
        None
    };
    let strings_truncated = scan.as_ref().is_some_and(|item| item.truncated);
    let extracted = scan.map(|item| item.values);
    let iocs = if options.iocs {
        Some(pe::iocs::extract(extracted.as_deref().unwrap_or(&[]))?)
    } else {
        None
    };
    let strings = if options.strings { extracted } else { None };
    let packers = pe::packer::detect(bytes, &sections)?;
    let triage = pe::triage::analyze(bytes, &headers, &sections)?;
    let toolchains = pe::identify::toolchains(
        bytes,
        &headers,
        triage.rich.as_ref(),
        &triage.clr,
        &imports,
        &triage.delay_imports,
    );
    let relocations = pe::triage::relocations(bytes, &headers, &sections);
    let capabilities = pe::imports::capabilities(&imports, &triage.delay_imports);
    let findings = collect_findings(&sections, &imports, &triage, &packers);

    Ok(report::Report {
        schema_version: report::SCHEMA_VERSION,
        file_name: options.display_name.clone(),
        size: u64::try_from(bytes.len()).unwrap_or(u64::MAX),
        md5: md5_hex(bytes),
        sha256: sha256_hex(bytes),
        imphash: triage.imphash,
        rich: triage.rich,
        entry_point: triage.entry_point,
        tls: triage.tls,
        resources: triage.resources,
        signature: triage.signature,
        overlay: triage.overlay,
        debug: triage.debug,
        clr: triage.clr,
        delay_imports: triage.delay_imports,
        checksum: triage.checksum,
        headers,
        sections,
        imports,
        exports,
        strings,
        strings_truncated,
        iocs,
        packers,
        toolchains,
        relocations,
        capabilities,
        findings,
    })
}

fn collect_findings(
    sections: &[pe::sections::Section],
    imports: &pe::imports::ImportTable,
    triage: &pe::triage::Triage,
    packers: &[pe::packer::PackerHit],
) -> Vec<report::Finding> {
    let mut findings = Vec::new();
    push_import_findings(&mut findings, imports, "");
    push_import_findings(&mut findings, &triage.delay_imports, "delay-load ");
    findings.extend(triage.extra_findings.iter().cloned());
    for section in sections {
        if section.permissions.is_rwx() {
            findings.push(report::Finding {
                severity: pe::Severity::High,
                rule: "rwx-section".to_string(),
                detail: format!("section {} is writable and executable", section.name),
            });
        }
        let executable = section.permissions.execute
            || section.characteristics & pe::sections::SCN_CNT_CODE != 0;
        if !executable || section.name.eq_ignore_ascii_case(".rsrc") {
            continue;
        }
        let severity = if section.entropy >= pe::packer::EXECUTABLE_SECTION_ENTROPY_PACKED {
            Some(pe::Severity::Medium)
        } else if section.entropy >= pe::packer::EXECUTABLE_SECTION_ENTROPY_SUSPICIOUS {
            Some(pe::Severity::Low)
        } else {
            None
        };
        if let Some(severity) = severity {
            findings.push(report::Finding {
                severity,
                rule: "high-entropy-section".to_string(),
                detail: format!("section {} entropy {:.2}", section.name, section.entropy),
            });
        }
    }
    let import_count = import_len(imports) + import_len(&triage.delay_imports);
    if packers.is_empty() && import_count < 5 {
        for section in sections {
            let executable = section.permissions.execute
                || section.characteristics & pe::sections::SCN_CNT_CODE != 0;
            if executable
                && !section.name.eq_ignore_ascii_case(".rsrc")
                && section.entropy >= pe::packer::EXECUTABLE_SECTION_ENTROPY_PACKED
            {
                findings.push(report::Finding {
                    severity: pe::Severity::Low,
                    rule: "packed-hint".to_string(),
                    detail: format!(
                        "section {} entropy {:.2} with {import_count} imports",
                        section.name, section.entropy
                    ),
                });
            }
        }
    }
    for hit in packers {
        let severity = match hit.confidence {
            pe::packer::Confidence::High => pe::Severity::High,
            pe::packer::Confidence::Medium => pe::Severity::Medium,
            pe::packer::Confidence::Low => pe::Severity::Low,
        };
        findings.push(report::Finding {
            severity,
            rule: "packer-section".to_string(),
            detail: format!("{} ({})", hit.family.as_str(), hit.indicators.join(", ")),
        });
    }
    findings.sort_by_key(|finding| std::cmp::Reverse(finding.severity));
    findings
}

fn push_import_findings(
    findings: &mut Vec<report::Finding>,
    imports: &pe::imports::ImportTable,
    prefix: &str,
) {
    for dll in &imports.dlls {
        for function in &dll.functions {
            let Some(hit) = &function.suspicious else {
                continue;
            };
            let symbol = function.name.as_deref().unwrap_or(hit.symbol);
            findings.push(report::Finding {
                severity: hit.severity,
                rule: "suspicious-import".to_string(),
                detail: format!(
                    "{prefix}{dll_name}!{symbol}: {reason}",
                    dll_name = dll.name,
                    reason = hit.reason
                ),
            });
        }
    }
}

fn import_len(imports: &pe::imports::ImportTable) -> usize {
    imports.dlls.iter().map(|dll| dll.functions.len()).sum()
}

fn md5_hex(bytes: &[u8]) -> String {
    use md5::Digest as _;
    hex::encode(md5::Md5::digest(bytes))
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}
