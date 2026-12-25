use pe_inspector::pe::Severity;
use pe_inspector::pe::imports::{lookup, mitre_technique};
use pe_inspector::pe::packer::{Confidence, PackerFamily, match_section_name};
use pe_inspector::pe::parser::{
    DLL_DYNAMIC_BASE, DLL_NX_COMPAT, DOS_MAGIC, FILE_DLL, PE_SIGNATURE, PE32_MAGIC, PE32PLUS_MAGIC,
    dll_mitigations, is_dll, machine_name,
};
use pe_inspector::pe::sections::{SCN_MEM_EXECUTE, SCN_MEM_READ, SCN_MEM_WRITE, SectionPerms};

#[test]
fn suspicious_imports_match_dll_stem_and_exact_symbol() {
    let alloc = lookup("kernel32.dll", "VirtualAlloc").expect("catalog hit");
    assert_eq!(alloc.severity, Severity::Medium);

    let remote = lookup(r"C:\Windows\System32\KERNEL32.DLL", "CreateRemoteThread").expect("path");
    assert_eq!(remote.severity, Severity::High);

    assert!(lookup("kernel32", "VirtualAlloc").is_some());
    assert!(lookup("kernel32.dll", "NotARealExport").is_none());
    assert!(lookup("kernel32.dll", "virtualalloc").is_none());

    for (dll, symbol) in [
        ("kernel32.dll", "WriteProcessMemory"),
        ("ntdll.dll", "NtCreateThreadEx"),
        ("ntdll.dll", "NtUnmapViewOfSection"),
        ("urlmon.dll", "URLDownloadToFileW"),
    ] {
        let hit = lookup(dll, symbol).expect(symbol);
        assert_eq!(hit.severity, Severity::High, "{symbol}");
    }

    let debugger = lookup("kernel32.dll", "IsDebuggerPresent").expect("debug");
    assert_eq!(debugger.severity, Severity::Medium);
    assert_eq!(
        debugger.class,
        pe_inspector::pe::imports::ApiClass::AntiAnalysis
    );

    let mutex = lookup("kernel32.dll", "CreateMutexW").expect("mutex");
    assert_eq!(mutex.severity, Severity::Info);
    assert_eq!(
        mitre_technique("CreateRemoteThread"),
        Some("T1055 Process Injection")
    );
    assert_eq!(mitre_technique("VirtualAlloc"), None);
}

#[test]
fn packer_names_distinguish_strong_and_weak_signals() {
    let upx = match_section_name("UPX0\0").expect("upx");
    assert_eq!(upx.family, PackerFamily::Upx);
    assert_eq!(upx.confidence, Confidence::High);

    let vmp = match_section_name(".vmp0").expect("vmprotect");
    assert_eq!(vmp.family, PackerFamily::VmProtect);

    let themida = match_section_name(".Themida").expect("themida");
    assert_eq!(themida.family, PackerFamily::Themida);

    let adata = match_section_name(".adata").expect("weak aspack hint");
    assert_eq!(adata.family, PackerFamily::Aspack);
    assert_eq!(adata.confidence, Confidence::Low);

    assert!(match_section_name(".text").is_none());
    assert!(match_section_name(".rsrc").is_none());
}

#[test]
fn section_permissions_and_pe_constants() {
    let rwx = SectionPerms::from_characteristics(SCN_MEM_READ | SCN_MEM_WRITE | SCN_MEM_EXECUTE);
    assert!(rwx.is_rwx());
    assert_eq!(rwx.label(), "rwx");

    let rx = SectionPerms::from_characteristics(SCN_MEM_READ | SCN_MEM_EXECUTE);
    assert!(!rx.is_rwx());
    assert_eq!(rx.label(), "r-x");

    assert_eq!(DOS_MAGIC, 0x5A4D);
    assert_eq!(PE_SIGNATURE, 0x0000_4550);
    assert_eq!(PE32_MAGIC, 0x10B);
    assert_eq!(PE32PLUS_MAGIC, 0x20B);
    assert_eq!(machine_name(0x8664), "x86_64");
    assert!(is_dll(FILE_DLL));

    let mitigations = dll_mitigations(DLL_DYNAMIC_BASE | DLL_NX_COMPAT);
    assert!(mitigations.aslr);
    assert!(mitigations.dep);
    assert!(!mitigations.cfg);
    assert!(!mitigations.no_seh);
}
