use serde::Serialize;
use x509_parser::prelude::*;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CertSummary {
    pub subject: String,
    pub issuer: String,
    pub is_ca: bool,
    pub self_signed: bool,
    pub not_before: String,
    pub not_after: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct SignatureInfo {
    pub present: bool,
    pub parsed: bool,
    pub certificate_count: u32,
    pub bytes: u64,
    pub signer: Option<String>,
    pub self_signed: bool,
    pub certificates: Vec<CertSummary>,
    pub note: String,
}

pub(crate) fn signature(bytes: &[u8], pe: &goblin::pe::PE<'_>) -> SignatureInfo {
    let Some(directory) = pe
        .header
        .optional_header
        .and_then(|header| header.data_directories.get_certificate_table().copied())
    else {
        return unsigned();
    };
    match attribute_certificates(bytes, directory.virtual_address, directory.size) {
        Ok(attributes) => from_attributes(&attributes),
        Err(reason) => SignatureInfo {
            present: true,
            parsed: false,
            bytes: u64::from(directory.size),
            note: format!(
                "The security directory is present, but the certificate table could not be parsed: {reason}"
            ),
            ..SignatureInfo::default()
        },
    }
}

fn unsigned() -> SignatureInfo {
    SignatureInfo {
        note: "No Authenticode certificate table.".to_string(),
        ..SignatureInfo::default()
    }
}

fn from_attributes(
    attributes: &[goblin::pe::certificate_table::AttributeCertificate<'_>],
) -> SignatureInfo {
    let mut certificates = Vec::new();
    let mut byte_len = 0u64;
    for attribute in attributes {
        byte_len = byte_len.saturating_add(u64::from(attribute.length));
        for cert in embedded_certs(attribute.certificate) {
            if certificates.len() >= 8 {
                break;
            }
            certificates.push(cert);
        }
    }
    let signer_cert = certificates
        .iter()
        .find(|cert| !cert.is_ca)
        .or_else(|| certificates.first());
    let signer = signer_cert.map(|cert| cn_or_subject(&cert.subject));
    let self_signed = signer_cert.is_some_and(|cert| cert.self_signed);
    let mut note = if signer.is_some() {
        "Subject taken from an embedded certificate. The chain was not validated, the digest was not checked, and the file was not executed.".to_string()
    } else {
        "A certificate table is present, but no subject name could be read. The chain was not validated.".to_string()
    };
    if self_signed {
        note.push_str(" The signer certificate is self-signed.");
    }
    if let Some(cert) = signer_cert
        && !cert.not_before.is_empty()
    {
        note.push_str(&format!(
            " Valid {} to {}.",
            cert.not_before, cert.not_after
        ));
    }
    SignatureInfo {
        present: true,
        parsed: true,
        certificate_count: u32::try_from(attributes.len()).unwrap_or(u32::MAX),
        bytes: byte_len,
        signer,
        self_signed,
        certificates,
        note,
    }
}

fn attribute_certificates<'a>(
    bytes: &'a [u8],
    offset: u32,
    size: u32,
) -> Result<Vec<goblin::pe::certificate_table::AttributeCertificate<'a>>, String> {
    let (start, end) = table_range(bytes, offset, size)?;
    let mut cursor = start;
    let mut attributes = Vec::new();
    while cursor < end {
        let before = cursor;
        let attribute =
            goblin::pe::certificate_table::AttributeCertificate::parse(bytes, &mut cursor)
                .map_err(|err| err.to_string())?;
        if cursor <= before {
            return Err("certificate table entry did not advance".to_string());
        }
        attributes.push(attribute);
    }
    if attributes.is_empty() {
        return Err("certificate table contained no entries".to_string());
    }
    Ok(attributes)
}

fn table_range(bytes: &[u8], offset: u32, size: u32) -> Result<(usize, usize), String> {
    if offset == 0 {
        return Err("security directory offset is 0".to_string());
    }
    if size == 0 {
        return Err("security directory size is 0".to_string());
    }
    let start = usize::try_from(offset)
        .map_err(|_| "security directory offset does not fit".to_string())?;
    let span =
        usize::try_from(size).map_err(|_| "security directory size does not fit".to_string())?;
    let end = start
        .checked_add(span)
        .ok_or_else(|| "security directory offset and size overflow".to_string())?;
    if end > bytes.len() {
        return Err(format!(
            "security directory offset {offset:#x} and size {size:#x} run past the end of the file"
        ));
    }
    Ok((start, end))
}

fn embedded_certs(blob: &[u8]) -> Vec<CertSummary> {
    let mut found = Vec::new();
    let mut index = 0;
    while index + 4 < blob.len() {
        if blob[index] == 0x30 && (blob[index + 1] & 0x80) != 0 {
            let (header, length) = der_length(&blob[index + 1..]);
            // `header` is the DER length field. The tag byte sits in front of it.
            let total = 1usize.saturating_add(header).saturating_add(length);
            if total > 32
                && index + total <= blob.len()
                && let Ok((_, cert)) = X509Certificate::from_der(&blob[index..index + total])
            {
                found.push(summarize(&cert));
                index += total;
                continue;
            }
        }
        index += 1;
    }
    found
}

fn der_length(bytes: &[u8]) -> (usize, usize) {
    if bytes.is_empty() {
        return (1, 0);
    }
    let first = bytes[0];
    if first & 0x80 == 0 {
        return (1, usize::from(first));
    }
    let octets = usize::from(first & 0x7f);
    if octets == 0 || octets > 3 || bytes.len() < 1 + octets {
        return (1, 0);
    }
    let mut length = 0usize;
    for byte in &bytes[1..1 + octets] {
        length = (length << 8) | usize::from(*byte);
    }
    (1 + octets, length)
}

fn summarize(cert: &X509Certificate<'_>) -> CertSummary {
    let is_ca = cert
        .basic_constraints()
        .ok()
        .flatten()
        .is_some_and(|constraint| constraint.value.ca);
    let subject = cert.subject().to_string();
    let issuer = cert.issuer().to_string();
    let validity = cert.validity();
    CertSummary {
        self_signed: subject == issuer,
        not_before: validity.not_before.to_string(),
        not_after: validity.not_after.to_string(),
        subject,
        issuer,
        is_ca,
    }
}

fn cn_or_subject(subject: &str) -> String {
    subject
        .split(',')
        .map(str::trim)
        .find_map(|part| part.strip_prefix("CN=").map(str::to_string))
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| subject.to_string())
}
