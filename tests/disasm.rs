use pe_inspector::pe::triage::{code_uses, disassemble_window};

#[test]
fn x64_sweep_keeps_going_after_an_undecodable_byte() {
    let bytes = [0x48u8, 0x31, 0xc0, 0x06, 0xc3];
    let window = disassemble_window(&bytes, 0x1_4000_1000, 0x1000, 64, 16);
    assert!(!window.truncated);
    assert!(window.lines.len() >= 3, "{:?}", window.lines);
    assert_eq!(window.lines[0].rva, 0x1000);
    assert!(
        window.lines[0].text.contains("xor"),
        "{}",
        window.lines[0].text
    );
    assert!(
        window.lines[1].text.starts_with("db "),
        "{}",
        window.lines[1].text
    );
    assert_eq!(window.lines[1].rva, 0x1003);
    assert!(
        window.lines[2].text.contains("ret"),
        "{}",
        window.lines[2].text
    );
    assert_eq!(window.lines[2].rva, 0x1004);
}

#[test]
fn line_cap_reports_truncation() {
    let window = disassemble_window(&[0x90, 0x90], 0x1000, 0x1000, 64, 1);
    assert_eq!(window.lines.len(), 1);
    assert!(window.truncated);
    assert!(
        window.lines[0].text.contains("nop"),
        "{}",
        window.lines[0].text
    );
}

#[test]
fn unknown_bitness_decodes_nothing() {
    let window = disassemble_window(&[0x90], 0, 0, 0, 8);
    assert!(window.lines.is_empty());
    assert!(!window.truncated);
}

#[test]
fn x64_rip_relative_call_is_a_use_of_the_slot() {
    // call qword ptr [rip+disp32] at VA 0x140000000. Next IP is +6, disp = 0xFFA.
    let bytes = [0xFFu8, 0x15, 0xFA, 0x0F, 0x00, 0x00, 0x90];
    let found = code_uses(&bytes, 0x1_4000_0000, 0x1000, 64, 0x1_4000_1000, 8);
    assert!(!found.truncated);
    assert_eq!(found.sites.len(), 1, "{:?}", found.sites);
    assert_eq!(found.sites[0].rva, 0x1000);
    assert!(
        found.sites[0].text.to_ascii_lowercase().contains("call"),
        "{}",
        found.sites[0].text
    );
}

#[test]
fn x64_direct_call_to_the_slot_is_a_use() {
    // call rel32. Next IP is +5, rel = 0xFFB.
    let bytes = [0xE8u8, 0xFB, 0x0F, 0x00, 0x00, 0x90];
    let found = code_uses(&bytes, 0x1_4000_0000, 0x2000, 64, 0x1_4000_1000, 8);
    assert_eq!(found.sites.len(), 1, "{:?}", found.sites);
    assert_eq!(found.sites[0].rva, 0x2000);
    assert!(
        found.sites[0].text.to_ascii_lowercase().contains("call"),
        "{}",
        found.sites[0].text
    );
}

#[test]
fn x86_absolute_indirect_call_is_a_use_of_the_slot() {
    // call dword ptr [0x401000], then nop, then mov eax, 0x402000.
    let bytes = [
        0xFFu8, 0x15, 0x00, 0x10, 0x40, 0x00, 0x90, 0xB8, 0x00, 0x20, 0x40, 0x00,
    ];
    let found = code_uses(&bytes, 0x401100, 0x1100, 32, 0x401000, 8);
    assert!(!found.truncated);
    assert_eq!(found.sites.len(), 1, "{:?}", found.sites);
    assert_eq!(found.sites[0].rva, 0x1100);
    assert!(
        found.sites[0].text.to_ascii_lowercase().contains("call"),
        "{}",
        found.sites[0].text
    );
}

#[test]
fn use_cap_stops_early() {
    // Two RIP-relative calls to the same slot. The second disp accounts for its own next IP.
    let bytes = [
        0xFFu8, 0x15, 0xFA, 0x0F, 0x00, 0x00, 0xFF, 0x15, 0xF4, 0x0F, 0x00, 0x00,
    ];
    let found = code_uses(&bytes, 0x1_4000_0000, 0x1000, 64, 0x1_4000_1000, 1);
    assert!(found.truncated);
    assert_eq!(found.sites.len(), 1, "{:?}", found.sites);
}

#[test]
fn unknown_bitness_finds_no_uses() {
    let found = code_uses(&[0x90], 0, 0, 0, 0x90, 8);
    assert!(found.sites.is_empty());
    assert!(!found.truncated);
}
