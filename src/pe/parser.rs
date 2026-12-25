use serde::Serialize;

use crate::{Error, Result};

pub const DOS_MAGIC: u16 = 0x5A4D;
pub const PE_SIGNATURE: u32 = 0x0000_4550;
pub const PE32_MAGIC: u16 = 0x10B;
pub const PE32PLUS_MAGIC: u16 = 0x20B;

pub const MACHINE_I386: u16 = 0x014C;
pub const MACHINE_AMD64: u16 = 0x8664;
pub const MACHINE_ARM64: u16 = 0xAA64;
pub const MACHINE_ARMNT: u16 = 0x01C4;

pub const FILE_DLL: u16 = 0x2000;
pub const FILE_EXECUTABLE_IMAGE: u16 = 0x0002;

pub const DLL_HIGH_ENTROPY_VA: u16 = 0x0020;
pub const DLL_DYNAMIC_BASE: u16 = 0x0040;
pub const DLL_NX_COMPAT: u16 = 0x0100;
pub const DLL_NO_SEH: u16 = 0x0400;
pub const DLL_GUARD_CF: u16 = 0x4000;

pub const DATA_DIRECTORY_NAMES: [&str; 16] = [
    "export",
    "import",
    "resource",
    "exception",
    "security",
    "relocation",
    "debug",
    "architecture",
    "global_ptr",
    "tls",
    "load_config",
    "bound_import",
    "iat",
    "delay_import",
    "clr",
    "reserved",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DosHeader {
    pub e_magic: u16,
    pub e_lfanew: i32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoffHeader {
    pub machine: u16,
    pub machine_name: String,
    pub number_of_sections: u16,
    pub time_date_stamp: u32,
    pub characteristics: u16,
    pub is_dll: bool,
    pub is_executable: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeKind {
    Pe32,
    Pe32Plus,
}

impl PeKind {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pe32 => "PE32",
            Self::Pe32Plus => "PE32+",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DataDirectory {
    pub name: String,
    pub virtual_address: u32,
    pub size: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DllMitigations {
    pub high_entropy_va: bool,
    pub aslr: bool,
    pub dep: bool,
    pub no_seh: bool,
    pub cfg: bool,
}

#[must_use]
pub const fn dll_mitigations(flags: u16) -> DllMitigations {
    DllMitigations {
        high_entropy_va: flags & DLL_HIGH_ENTROPY_VA != 0,
        aslr: flags & DLL_DYNAMIC_BASE != 0,
        dep: flags & DLL_NX_COMPAT != 0,
        no_seh: flags & DLL_NO_SEH != 0,
        cfg: flags & DLL_GUARD_CF != 0,
    }
}

#[must_use]
pub const fn is_dll(characteristics: u16) -> bool {
    characteristics & FILE_DLL != 0
}

#[must_use]
pub const fn machine_name(machine: u16) -> &'static str {
    match machine {
        MACHINE_I386 => "i386",
        MACHINE_AMD64 => "x86_64",
        MACHINE_ARM64 => "arm64",
        MACHINE_ARMNT => "arm",
        0x0200 => "ia64",
        _ => "unknown",
    }
}

#[must_use]
pub const fn subsystem_name(subsystem: u16) -> &'static str {
    match subsystem {
        1 => "native",
        2 => "windows_gui",
        3 => "windows_cui",
        5 => "os2_cui",
        7 => "posix_cui",
        9 => "windows_ce_gui",
        10 => "efi_application",
        11 => "efi_boot_service",
        12 => "efi_runtime",
        13 => "efi_rom",
        14 => "xbox",
        16 => "windows_boot_application",
        _ => "unknown",
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct OptionalHeader {
    pub magic: u16,
    pub kind: PeKind,
    pub major_linker_version: u8,
    pub minor_linker_version: u8,
    pub address_of_entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub subsystem: u16,
    pub subsystem_name: String,
    pub dll_characteristics: u16,
    pub mitigations: DllMitigations,
    pub size_of_image: u32,
    pub data_directories: Vec<DataDirectory>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PeHeaders {
    pub dos: DosHeader,
    pub signature: u32,
    pub coff: CoffHeader,
    pub optional: OptionalHeader,
}

pub fn parse(bytes: &[u8]) -> Result<PeHeaders> {
    let pe = super::open_pe(bytes)?;
    let header = &pe.header;
    let e_lfanew = i32::try_from(header.dos_header.pe_pointer).map_err(|_| Error::NotPe {
        reason: format!(
            "e_lfanew {:#x} does not fit in a signed 32-bit offset",
            header.dos_header.pe_pointer
        ),
    })?;
    let Some(optional) = header.optional_header else {
        return Err(Error::NotPe {
            reason: "missing optional header".to_string(),
        });
    };
    let kind = match optional.standard_fields.magic {
        PE32_MAGIC => PeKind::Pe32,
        PE32PLUS_MAGIC => PeKind::Pe32Plus,
        magic => {
            return Err(Error::NotPe {
                reason: format!("optional header magic {magic:#06x}"),
            });
        }
    };
    let windows = &optional.windows_fields;
    let data_directories = (0..DATA_DIRECTORY_NAMES.len())
        .map(|index| {
            let (virtual_address, size) = optional
                .data_directories
                .data_directories
                .get(index)
                .and_then(|slot| *slot)
                .map(|(_, dir)| (dir.virtual_address, dir.size))
                .unwrap_or((0, 0));
            DataDirectory {
                name: DATA_DIRECTORY_NAMES[index].to_string(),
                virtual_address,
                size,
            }
        })
        .collect();

    Ok(PeHeaders {
        dos: DosHeader {
            e_magic: header.dos_header.signature,
            e_lfanew,
        },
        signature: header.signature,
        coff: CoffHeader {
            machine: header.coff_header.machine,
            machine_name: machine_name(header.coff_header.machine).to_string(),
            number_of_sections: header.coff_header.number_of_sections,
            time_date_stamp: header.coff_header.time_date_stamp,
            characteristics: header.coff_header.characteristics,
            is_dll: is_dll(header.coff_header.characteristics),
            is_executable: header.coff_header.characteristics & FILE_EXECUTABLE_IMAGE != 0,
        },
        optional: OptionalHeader {
            magic: optional.standard_fields.magic,
            kind,
            major_linker_version: optional.standard_fields.major_linker_version,
            minor_linker_version: optional.standard_fields.minor_linker_version,
            address_of_entry_point: optional.standard_fields.address_of_entry_point,
            image_base: windows.image_base,
            section_alignment: windows.section_alignment,
            file_alignment: windows.file_alignment,
            subsystem: windows.subsystem,
            subsystem_name: subsystem_name(windows.subsystem).to_string(),
            dll_characteristics: windows.dll_characteristics,
            mitigations: dll_mitigations(windows.dll_characteristics),
            size_of_image: windows.size_of_image,
            data_directories,
        },
    })
}
