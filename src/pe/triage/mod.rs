mod disasm;
mod hash;
mod reloc;
mod resources;
mod signals;
mod signature;

pub use disasm::{CodeUse, CodeUses, DisasmWindow, code_uses, disassemble_window};
pub use hash::{ChecksumInfo, RichHeaderInfo, RichTool};
pub use reloc::RelocationInfo;
pub(crate) use reloc::relocations;
pub use resources::{ResourceNode, Resources, VersionStrings};
pub use signals::{ClrInfo, DebugInfo, DisasmLine, EntryPoint, Overlay, TlsCallback, TlsInfo};
pub use signature::{CertSummary, SignatureInfo};

use crate::Result;
use crate::pe::imports::ImportTable;
use crate::pe::parser::PeHeaders;
use crate::pe::sections::Section;
use crate::report::Finding;

#[derive(Debug, Clone, PartialEq)]
pub struct Triage {
    pub imphash: Option<String>,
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
    pub extra_findings: Vec<Finding>,
}

pub fn analyze(bytes: &[u8], headers: &PeHeaders, sections: &[Section]) -> Result<Triage> {
    let pe = super::open_pe(bytes)?;
    let imphash = hash::imphash(&pe.imports);
    let rich = hash::rich_header(bytes, &pe);
    let checksum = hash::checksum(bytes, &pe);
    let entry_point = signals::entry_point(bytes, &pe, sections);
    let tls = signals::tls(&pe, sections);
    let resources = resources::resources(bytes, &pe, sections);
    let signature = signature::signature(bytes, &pe);
    let overlay = signals::overlay(bytes, &pe, sections);
    let debug = signals::debug_info(&pe);
    let clr = signals::clr_info(&pe);
    let delay_imports = signals::delay_imports(bytes, &pe, sections);
    let extra_findings = signals::extra_findings(
        headers,
        sections,
        &entry_point,
        &tls,
        &overlay,
        &clr,
        &checksum,
    );
    Ok(Triage {
        imphash,
        rich,
        entry_point,
        tls,
        resources,
        signature,
        overlay,
        debug,
        clr,
        delay_imports,
        checksum,
        extra_findings,
    })
}
