use pe_inspector::report::{Report, SCHEMA_VERSION, render_json, render_text};

#[test]
fn text_and_json_include_the_sections_the_cli_will_print() {
    let report = sample(true);
    let text = render_text(&report);
    assert!(text.contains("schema: 1"));
    assert!(text.contains("file: demo.exe"));
    assert!(text.contains("dos_magic: MZ"));
    assert!(text.contains("kind: PE32+"));
    assert!(text.contains("machine: x86_64"));
    assert!(text.contains("r-x"));
    assert!(text.contains("VirtualAlloc"));
    assert!(text.contains("https://example.invalid/path"));
    assert!(text.contains("203.0.113.10"));
    assert!(text.contains("upx"));
    assert!(text.contains("suspicious-import"));

    let json = render_json(&report).expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("parse json");
    assert_eq!(value["schema_version"], SCHEMA_VERSION);
    assert_eq!(value["file_name"], "demo.exe");
    assert_eq!(value["headers"]["optional"]["kind"], "pe32_plus");
    assert_eq!(
        value["imports"]["dlls"][0]["functions"][0]["name"],
        "VirtualAlloc"
    );
    assert!(value.get("strings").is_some());
    assert!(value.get("iocs").is_some());
    assert!(!json.contains('\u{1b}'), "JSON must not contain ANSI color");
}

#[test]
fn optional_sections_are_omitted_until_the_cli_asks_for_them() {
    let report = sample(false);
    let text = render_text(&report);
    assert!(!text.contains("strings"));
    assert!(!text.contains("iocs"));

    let json = render_json(&report).expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("parse json");
    assert!(value.get("strings").is_none());
    assert!(value.get("iocs").is_none());
    assert!(value.get("strings_truncated").is_none());
    assert!(!text.contains("list stopped"));
}

#[test]
fn a_capped_string_list_says_so_only_when_strings_are_printed() {
    let mut report = sample(true);
    report.strings_truncated = true;
    let text = render_text(&report);
    assert!(text.contains("list stopped at the cap; later text was not kept"));
    let json = render_json(&report).expect("json");
    let value: serde_json::Value = serde_json::from_str(&json).expect("parse json");
    assert_eq!(value["strings_truncated"], true);

    let mut quiet = sample(false);
    quiet.strings_truncated = true;
    let quiet_text = render_text(&quiet);
    assert!(!quiet_text.contains("list stopped"));
    assert!(!quiet_text.contains("strings"));
}

fn sample(with_optional: bool) -> Report {
    use pe_inspector::pe::Severity;
    use pe_inspector::pe::imports::{
        ExportedSymbol, ImportTable, ImportedDll, ImportedFunction, lookup,
    };
    use pe_inspector::pe::iocs::IocSet;
    use pe_inspector::pe::packer::{Confidence, PackerFamily, PackerHit};
    use pe_inspector::pe::parser::{
        CoffHeader, DLL_DYNAMIC_BASE, DLL_NX_COMPAT, DOS_MAGIC, DataDirectory, DosHeader,
        MACHINE_AMD64, OptionalHeader, PE_SIGNATURE, PE32PLUS_MAGIC, PeHeaders, PeKind,
        dll_mitigations, subsystem_name,
    };
    use pe_inspector::pe::sections::{SCN_MEM_EXECUTE, SCN_MEM_READ, Section, SectionPerms};
    use pe_inspector::pe::strings::{ExtractedString, StringEncoding};
    use pe_inspector::report::Finding;

    let flags = SCN_MEM_READ | SCN_MEM_EXECUTE;
    let mitigations = dll_mitigations(DLL_DYNAMIC_BASE | DLL_NX_COMPAT);
    Report {
        schema_version: SCHEMA_VERSION,
        file_name: "demo.exe".to_string(),
        size: 4096,
        md5: "00112233445566778899aabbccddeeff".to_string(),
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_string(),
        imphash: None,
        rich: None,
        entry_point: pe_inspector::pe::triage::EntryPoint::default(),
        tls: pe_inspector::pe::triage::TlsInfo::default(),
        resources: pe_inspector::pe::triage::Resources::default(),
        signature: pe_inspector::pe::triage::SignatureInfo::default(),
        overlay: pe_inspector::pe::triage::Overlay::default(),
        debug: pe_inspector::pe::triage::DebugInfo::default(),
        clr: pe_inspector::pe::triage::ClrInfo::default(),
        delay_imports: ImportTable::default(),
        checksum: pe_inspector::pe::triage::ChecksumInfo::default(),
        headers: PeHeaders {
            dos: DosHeader {
                e_magic: DOS_MAGIC,
                e_lfanew: 0x80,
            },
            signature: PE_SIGNATURE,
            coff: CoffHeader {
                machine: MACHINE_AMD64,
                machine_name: "x86_64".to_string(),
                number_of_sections: 1,
                time_date_stamp: 0,
                characteristics: 0x0022,
                is_dll: false,
                is_executable: true,
            },
            optional: OptionalHeader {
                magic: PE32PLUS_MAGIC,
                kind: PeKind::Pe32Plus,
                major_linker_version: 14,
                minor_linker_version: 0,
                address_of_entry_point: 0x1000,
                image_base: 0x0000_0001_4000_0000,
                section_alignment: 0x1000,
                file_alignment: 0x200,
                subsystem: 3,
                subsystem_name: subsystem_name(3).to_string(),
                dll_characteristics: DLL_DYNAMIC_BASE | DLL_NX_COMPAT,
                mitigations,
                size_of_image: 0x2000,
                data_directories: vec![DataDirectory {
                    name: "import".to_string(),
                    virtual_address: 0x1500,
                    size: 0x28,
                }],
            },
        },
        sections: vec![Section {
            name: ".text".to_string(),
            virtual_address: 0x1000,
            virtual_size: 0x200,
            raw_offset: 0x400,
            raw_size: 0x200,
            characteristics: flags,
            permissions: SectionPerms::from_characteristics(flags),
            entropy: 6.20,
        }],
        imports: ImportTable {
            dlls: vec![ImportedDll {
                name: "kernel32.dll".to_string(),
                functions: vec![ImportedFunction {
                    name: Some("VirtualAlloc".to_string()),
                    ordinal: Some(1),
                    rva: 0x1500,
                    file_offset: Some(0x500),
                    suspicious: lookup("kernel32.dll", "VirtualAlloc").copied(),
                }],
            }],
        },
        exports: vec![ExportedSymbol {
            name: Some("Demo".to_string()),
            ordinal: 1,
            rva: 0x1000,
        }],
        strings_truncated: false,
        strings: with_optional.then(|| {
            vec![ExtractedString {
                offset: 0x100,
                encoding: StringEncoding::Ascii,
                value: "hello".to_string(),
                key: None,
            }]
        }),
        iocs: with_optional.then(|| IocSet {
            urls: vec!["https://example.invalid/path".to_string()],
            ips: vec!["203.0.113.10".to_string()],
            domains: vec!["example.invalid".to_string()],
            registry_keys: vec![r"HKLM\Software\Example".to_string()],
            mutexes: vec![r"Global\Example".to_string()],
            keywords: vec!["password: password=example".to_string()],
            executables: vec!["cmd.exe".to_string()],
        }),
        packers: vec![PackerHit {
            family: PackerFamily::Upx,
            confidence: Confidence::High,
            indicators: vec!["section UPX0".to_string()],
        }],
        toolchains: vec![],
        relocations: pe_inspector::pe::triage::RelocationInfo::default(),
        capabilities: vec![],
        findings: vec![Finding {
            severity: Severity::Medium,
            rule: "suspicious-import".to_string(),
            detail: "kernel32.dll!VirtualAlloc".to_string(),
        }],
    }
}
