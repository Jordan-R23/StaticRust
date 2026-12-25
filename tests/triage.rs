use pe_inspector::{InspectOptions, inspect};

#[test]
fn minimal_image_reports_entry_overlay_rich_and_timestamp() {
    let mut bytes = minimal_pe();
    append_rich(&mut bytes);
    let tail = [0x41u8; 16];
    bytes.extend_from_slice(&tail);

    let report = inspect(
        &bytes,
        &InspectOptions {
            display_name: "memory.exe".to_string(),
            strings: false,
            iocs: false,
            max_strings: None,
        },
    )
    .expect("minimal PE");

    assert!(report.imphash.is_none());
    let rich = report.rich.expect("rich header");
    assert!(!rich.hash.is_empty());
    assert!(rich.entries >= 1);
    assert_eq!(report.entry_point.section.as_deref(), Some(".text"));
    assert!(report.entry_point.executable);
    assert!(!report.entry_point.past_raw);
    assert!(
        report
            .entry_point
            .instructions
            .iter()
            .any(|line| line.text.contains("mov"))
    );
    assert!(
        report
            .entry_point
            .instructions
            .iter()
            .any(|line| line.text.contains("ret"))
    );
    assert!(report.overlay.present);
    assert_eq!(report.overlay.size, 16);
    assert!(!report.overlay.authenticode_only);
    assert!(!report.signature.present);
    assert!(
        report
            .findings
            .iter()
            .any(|finding| finding.rule == "timestamp-zero")
    );

    let computed = report.checksum.computed;
    let checksum_at = 0x80 + 0x58;
    bytes[checksum_at..checksum_at + 4].copy_from_slice(&computed.to_le_bytes());
    let checked = inspect(
        &bytes,
        &InspectOptions {
            display_name: "memory.exe".to_string(),
            strings: false,
            iocs: false,
            max_strings: None,
        },
    )
    .expect("checksummed PE");
    assert!(checked.checksum.matches);
    assert_eq!(checked.checksum.stored, computed);
}

#[test]
fn security_directory_past_the_end_still_parses() {
    let mut bytes = minimal_pe();
    put_u32(&mut bytes, 0x118, 0x10_0000);
    put_u32(&mut bytes, 0x11c, 0x100);

    let report = inspect_bytes(&bytes);
    assert!(report.signature.present);
    assert!(!report.signature.parsed);
    assert!(report.signature.signer.is_none());
    assert!(
        report
            .signature
            .note
            .contains("run past the end of the file"),
        "{}",
        report.signature.note
    );
    assert!(!report.sections.is_empty());
}

#[test]
fn security_directory_with_a_bad_blob_still_parses() {
    let mut bytes = minimal_pe();
    let offset = u32::try_from(bytes.len()).expect("offset");
    bytes.extend_from_slice(&8u32.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    bytes.extend_from_slice(&0u16.to_le_bytes());
    put_u32(&mut bytes, 0x118, offset);
    put_u32(&mut bytes, 0x11c, 8);

    let report = inspect_bytes(&bytes);
    assert!(report.signature.present);
    assert!(!report.signature.parsed);
    assert!(
        report.signature.note.contains("could not be parsed"),
        "{}",
        report.signature.note
    );
}

#[test]
fn zero_security_directory_size_is_recorded() {
    let mut bytes = minimal_pe();
    put_u32(&mut bytes, 0x118, 0x200);
    put_u32(&mut bytes, 0x11c, 0);

    let report = inspect_bytes(&bytes);
    assert!(report.signature.present);
    assert!(!report.signature.parsed);
    assert!(
        report.signature.note.contains("size is 0"),
        "{}",
        report.signature.note
    );
}

#[test]
fn readable_certificate_entry_is_kept() {
    let mut bytes = minimal_pe();
    let offset = u32::try_from(bytes.len()).expect("offset");
    bytes.extend_from_slice(&24u32.to_le_bytes());
    bytes.extend_from_slice(&0x0200u16.to_le_bytes());
    bytes.extend_from_slice(&0x0002u16.to_le_bytes());
    bytes.extend_from_slice(&[0u8; 16]);
    put_u32(&mut bytes, 0x118, offset);
    put_u32(&mut bytes, 0x11c, 24);

    let report = inspect_bytes(&bytes);
    assert!(report.signature.present);
    assert!(report.signature.parsed);
    assert_eq!(report.signature.certificate_count, 1);
    assert!(report.signature.signer.is_none());
    assert!(report.signature.note.contains("no subject name"));
}

#[test]
fn broken_nt_headers_are_not_a_pe() {
    let mut bytes = vec![0u8; 128];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());

    let err = inspect(
        &bytes,
        &InspectOptions {
            display_name: "broken.exe".to_string(),
            strings: false,
            iocs: false,
            max_strings: None,
        },
    )
    .expect_err("broken NT headers");
    let text = err.to_string();
    assert!(text.contains("not a PE"), "{text}");
    assert!(!text.to_ascii_lowercase().contains("certificate"), "{text}");
}

fn inspect_bytes(bytes: &[u8]) -> pe_inspector::report::Report {
    inspect(
        bytes,
        &InspectOptions {
            display_name: "memory.exe".to_string(),
            strings: false,
            iocs: false,
            max_strings: None,
        },
    )
    .expect("image with a bad security directory is still a PE")
}

fn minimal_pe() -> Vec<u8> {
    let mut bytes = vec![0u8; 0x400];
    bytes[0] = b'M';
    bytes[1] = b'Z';
    bytes[0x3c..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    bytes[0x80..0x84].copy_from_slice(b"PE\0\0");
    put_u16(&mut bytes, 0x84, 0x014c);
    put_u16(&mut bytes, 0x86, 1);
    put_u16(&mut bytes, 0x94, 0xe0);
    put_u16(&mut bytes, 0x96, 0x0102);
    put_u16(&mut bytes, 0x98, 0x10b);
    bytes[0x9a] = 14;
    put_u32(&mut bytes, 0x9c, 0x200);
    put_u32(&mut bytes, 0xa8, 0x1000);
    put_u32(&mut bytes, 0xac, 0x1000);
    put_u32(&mut bytes, 0xb0, 0x2000);
    put_u32(&mut bytes, 0xb4, 0x0040_0000);
    put_u32(&mut bytes, 0xb8, 0x1000);
    put_u32(&mut bytes, 0xbc, 0x200);
    put_u16(&mut bytes, 0xc0, 6);
    put_u16(&mut bytes, 0xc8, 6);
    put_u32(&mut bytes, 0xd0, 0x2000);
    put_u32(&mut bytes, 0xd4, 0x200);
    put_u16(&mut bytes, 0xdc, 3);
    put_u32(&mut bytes, 0xe0, 0x10_0000);
    put_u32(&mut bytes, 0xe4, 0x1000);
    put_u32(&mut bytes, 0xe8, 0x10_0000);
    put_u32(&mut bytes, 0xec, 0x1000);
    put_u32(&mut bytes, 0xf4, 16);
    bytes[0x178..0x180].copy_from_slice(b".text\0\0\0");
    put_u32(&mut bytes, 0x178 + 8, 0x200);
    put_u32(&mut bytes, 0x178 + 12, 0x1000);
    put_u32(&mut bytes, 0x178 + 16, 0x200);
    put_u32(&mut bytes, 0x178 + 20, 0x200);
    put_u32(&mut bytes, 0x178 + 36, 0x6000_0020);
    bytes[0x200] = 0xb8;
    bytes[0x201..0x205].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    bytes[0x205] = 0xc3;
    bytes
}

fn append_rich(bytes: &mut [u8]) {
    let key = 0x1234_5678u32;
    let mut cursor = 0x40;
    put_u32(bytes, cursor, 0x536e_6144 ^ key);
    cursor += 4;
    put_u32(bytes, cursor, key);
    cursor += 4;
    put_u32(bytes, cursor, key);
    cursor += 4;
    let comp = (0x00ffu32 << 16) | 0x1c7d;
    put_u32(bytes, cursor, comp ^ key);
    cursor += 4;
    put_u32(bytes, cursor, 1 ^ key);
    cursor += 4;
    bytes[cursor..cursor + 4].copy_from_slice(b"Rich");
    cursor += 4;
    put_u32(bytes, cursor, key);
}

fn put_u16(bytes: &mut [u8], offset: usize, value: u16) {
    bytes[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
}

fn put_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}
