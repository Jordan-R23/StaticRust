pub mod identify;
pub mod imports;
pub mod iocs;
pub mod packer;
pub mod parser;
pub mod sections;
pub mod strings;
pub mod triage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
}

impl Severity {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

pub(crate) fn open_pe(bytes: &[u8]) -> crate::Result<goblin::pe::PE<'_>> {
    const DOS_HEADER_SIZE: usize = 64;
    if bytes.len() < DOS_HEADER_SIZE {
        return Err(crate::Error::Truncated {
            needed: DOS_HEADER_SIZE,
            available: bytes.len(),
        });
    }
    let magic = u16::from_le_bytes([bytes[0], bytes[1]]);
    if magic != parser::DOS_MAGIC {
        return Err(crate::Error::NotPe {
            reason: format!(
                "e_magic is {magic:#06x}, expected MZ ({:#06x})",
                parser::DOS_MAGIC
            ),
        });
    }
    // Goblin aborts the image when the certificate table offset, size, or blob
    // is invalid. That table is optional and is read while building the signature.
    let mut options = goblin::pe::options::ParseOptions::default();
    options.parse_attribute_certificates = false;
    goblin::pe::PE::parse_with_opts(bytes, &options).map_err(|err| map_goblin(err, bytes.len()))
}

fn map_goblin(err: goblin::error::Error, available: usize) -> crate::Error {
    match err {
        goblin::error::Error::BufferTooShort(needed, _) => {
            crate::Error::Truncated { needed, available }
        }
        goblin::error::Error::Scroll(err) => crate::Error::NotPe {
            reason: err.to_string(),
        },
        goblin::error::Error::BadMagic(magic) => crate::Error::NotPe {
            reason: format!("bad magic {magic:#x}"),
        },
        goblin::error::Error::Malformed(reason) => crate::Error::NotPe { reason },
        other => crate::Error::NotPe {
            reason: other.to_string(),
        },
    }
}
