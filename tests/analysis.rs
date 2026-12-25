use pe_inspector::pe::iocs::{self, IocSet};
use pe_inspector::pe::packer::{self, Confidence, PackerFamily};
use pe_inspector::pe::sections::{self, SCN_MEM_EXECUTE, SCN_MEM_READ, Section, SectionPerms};
use pe_inspector::pe::strings::{self, ExtractedString, StringEncoding, StringOptions};

fn close(actual: f64, expected: f64) {
    assert!(
        (actual - expected).abs() < 1e-9,
        "entropy {actual} != {expected}"
    );
}

#[test]
fn shannon_entropy_matches_the_defined_cases() {
    close(sections::shannon_entropy(&[]).unwrap(), 0.0);
    close(sections::shannon_entropy(&[0x41; 32]).unwrap(), 0.0);
    close(sections::shannon_entropy(&[0x00, 0x01]).unwrap(), 1.0);
    let every_byte: Vec<u8> = (0..=255).collect();
    close(sections::shannon_entropy(&every_byte).unwrap(), 8.0);
}

#[test]
fn strings_keep_terminated_ascii_and_utf16_only() {
    let mut bytes = b"hello\0".to_vec();
    bytes.extend(b"ab\0");
    bytes.extend(b"no-nul");
    bytes.push(0x01);
    for unit in "wide".encode_utf16().chain(std::iter::once(0)) {
        bytes.extend(unit.to_le_bytes());
    }
    bytes.extend(b"dangling");

    let found = strings::extract(&bytes, &StringOptions::default())
        .unwrap()
        .values;
    assert!(found.iter().any(|item| {
        item.encoding == StringEncoding::Ascii && item.value == "hello" && item.offset == 0
    }));
    assert!(
        found
            .iter()
            .any(|item| { item.encoding == StringEncoding::Utf16Le && item.value == "wide" })
    );
    assert!(found.iter().any(|item| item.value == "no-nul"));
    assert!(found.iter().all(|item| item.value != "ab"));
    assert!(found.iter().all(|item| item.value != "dangling"));
}

#[test]
fn string_cap_stops_the_scan() {
    let scan = strings::extract(
        b"alpha\0bravo\0",
        &StringOptions {
            min_length: 4,
            max_count: Some(1),
        },
    )
    .unwrap();
    assert!(scan.truncated);
    assert_eq!(scan.values.len(), 1);
    assert_eq!(scan.values[0].value, "alpha");
}

#[test]
fn iocs_classify_urls_ips_domains_keys_and_mutexes() {
    let strings = vec![
        text(0, "https://example.invalid/a"),
        text(40, "example.invalid"),
        text(80, "notes.example"),
        text(120, "203.0.113.10"),
        text(140, "999.1.1.1"),
        text(160, "kernel32.dll"),
        text(180, "HKLM\\Software\\Example"),
        text(220, "CreateMutexA"),
        text(240, "Local\\DemoMutex"),
        text(280, "hello"),
        text(300, "ftp://files.example.test/drop"),
        text(340, "hxxp://defanged.example.test/gate"),
        text(380, "www.fixture.example.test/panel"),
        text(420, "password=hunter2"),
        text(450, "api_key=fixture-key"),
        text(480, "token=abc"),
        text(500, "secretary"),
        text(520, "tokenizer"),
        text(540, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        text(600, r"C:\Windows\System32\cmd.exe"),
        text(660, "powershell.exe"),
        text(700, "payload"),
        text(720, "beacon.example.test"),
    ];
    let iocs = iocs::extract(&strings).unwrap();
    assert_eq!(
        iocs.urls,
        vec![
            "https://example.invalid/a".to_string(),
            "ftp://files.example.test/drop".to_string(),
            "hxxp://defanged.example.test/gate".to_string(),
            "www.fixture.example.test/panel".to_string(),
        ]
    );
    assert_eq!(iocs.ips, vec!["203.0.113.10".to_string()]);
    assert_eq!(
        iocs.domains,
        vec![
            "notes.example".to_string(),
            "beacon.example.test".to_string(),
        ]
    );
    assert_eq!(
        iocs.registry_keys,
        vec![
            "HKLM\\Software\\Example".to_string(),
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run".to_string(),
        ]
    );
    assert_eq!(iocs.mutexes, vec!["Local\\DemoMutex".to_string()]);
    assert_eq!(
        iocs.keywords,
        vec![
            "password: password=hunter2".to_string(),
            "api_key: api_key=fixture-key".to_string(),
            "token: token=abc".to_string(),
            "payload: payload".to_string(),
        ]
    );
    assert_eq!(
        iocs.executables,
        vec![
            r"C:\Windows\System32\cmd.exe".to_string(),
            "powershell.exe".to_string(),
        ]
    );
    assert_ne!(iocs, IocSet::empty());
}

#[test]
fn packer_names_merge_by_family_and_ignore_rsrc() {
    let sections = vec![
        section("UPX0"),
        section("UPX1"),
        section(".rsrc"),
        section(".adata"),
    ];
    let hits = packer::detect(&[], &sections).unwrap();
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[0].family, PackerFamily::Upx);
    assert_eq!(hits[0].confidence, Confidence::High);
    assert_eq!(
        hits[0].indicators,
        vec!["section UPX0".to_string(), "section UPX1".to_string()]
    );
    assert_eq!(hits[1].family, PackerFamily::Aspack);
    assert_eq!(hits[1].confidence, Confidence::Low);
}

fn text(offset: usize, value: &str) -> ExtractedString {
    ExtractedString {
        offset,
        encoding: StringEncoding::Ascii,
        value: value.to_string(),
        key: None,
    }
}

fn section(name: &str) -> Section {
    let characteristics = SCN_MEM_READ | SCN_MEM_EXECUTE;
    Section {
        name: name.to_string(),
        virtual_address: 0x1000,
        virtual_size: 0x200,
        raw_offset: 0x400,
        raw_size: 0x200,
        characteristics,
        permissions: SectionPerms::from_characteristics(characteristics),
        entropy: 0.0,
    }
}
