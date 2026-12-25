use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use super::strings::ExtractedString;
use crate::Result;

static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:(?:https?|hxxps?|ftp)://|www\.)[^\s<>"'\\]+"#).expect("url pattern")
});
static KEYWORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:passwords?|passwds?|pwd|secrets?|api[-_ ]?keys?|access[-_ ]?keys?|private[-_ ]?keys?|credentials?|bearer|authorization)\b|\btokens?\s*[:=]",
    )
    .expect("keyword pattern")
});
static IPV4: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("ipv4 pattern"));
static DOMAIN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,}\b")
        .expect("domain pattern")
});
static REGISTRY: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)\b(?:HKLM|HKCU|HKCR|HKU|HKCC|HKEY_LOCAL_MACHINE|HKEY_CURRENT_USER|HKEY_CLASSES_ROOT|HKEY_USERS|HKEY_CURRENT_CONFIG)(?:\\[^\s<>"']+)?|\bSoftware\\Microsoft\\Windows\\CurrentVersion\\Run(?:OnceEx|Once)?|\bSoftware\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon|\bImage File Execution Options|\bAppInit_DLLs\b|\bAppCertDLLs\b"#,
    )
    .expect("registry pattern")
});
static EXECUTABLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?:[a-z]:\\|\\\\|%[^%\\]+%\\)?(?:[\w .-]+\\)*[\w.-]+\.(?:exe|scr|bat|cmd|ps1|vbs|hta|msi)\b"#,
    )
    .expect("executable pattern")
});
static PAYLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:payloads?|shellcodes?|meterpreters?|implants?|droppers?|stagers?)\b|\bbeacons?",
    )
    .expect("payload pattern")
});

const FILE_TLDS: &[&str] = &[
    "dll", "exe", "sys", "ocx", "mui", "tlb", "pdb", "txt", "xml", "json", "ini", "dat", "bin",
    "obj", "lib", "cpp", "hpp", "res", "manifest",
];

const MUTEX_APIS: &[&str] = &["CreateMutexA", "CreateMutexW", "CreateMutex"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IocSet {
    pub urls: Vec<String>,
    pub ips: Vec<String>,
    pub domains: Vec<String>,
    pub registry_keys: Vec<String>,
    pub mutexes: Vec<String>,
    pub keywords: Vec<String>,
    pub executables: Vec<String>,
}

impl IocSet {
    #[must_use]
    pub const fn empty() -> Self {
        Self {
            urls: Vec::new(),
            ips: Vec::new(),
            domains: Vec::new(),
            registry_keys: Vec::new(),
            mutexes: Vec::new(),
            keywords: Vec::new(),
            executables: Vec::new(),
        }
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.urls.is_empty()
            && self.ips.is_empty()
            && self.domains.is_empty()
            && self.registry_keys.is_empty()
            && self.mutexes.is_empty()
            && self.keywords.is_empty()
            && self.executables.is_empty()
    }
}

pub fn extract(strings: &[ExtractedString]) -> Result<IocSet> {
    let mut urls = Vec::new();
    let mut ips = Vec::new();
    let mut domains = Vec::new();
    let mut registry_keys = Vec::new();
    let mut keywords = Vec::new();
    let mut executables = Vec::new();
    let mut url_hosts = Vec::new();

    for item in strings {
        for matched in URL.find_iter(&item.value) {
            push_unique(&mut urls, matched.as_str());
            if let Some(host) = url_host(matched.as_str()) {
                push_unique_ignore_ascii_case(&mut url_hosts, &host);
            }
        }
        for matched in IPV4.find_iter(&item.value) {
            if valid_ipv4(matched.as_str()) {
                push_unique(&mut ips, matched.as_str());
            }
        }
        for matched in DOMAIN.find_iter(&item.value) {
            let host = matched.as_str();
            if file_extension_name(host) {
                continue;
            }
            if url_hosts
                .iter()
                .any(|known| known.eq_ignore_ascii_case(host))
            {
                continue;
            }
            let inside_url = URL
                .find_iter(&item.value)
                .any(|url| matched.start() >= url.start() && matched.end() <= url.end());
            if inside_url {
                continue;
            }
            push_unique_ignore_ascii_case(&mut domains, host);
        }
        for matched in REGISTRY.find_iter(&item.value) {
            push_unique(&mut registry_keys, matched.as_str());
        }
        for matched in KEYWORD
            .find_iter(&item.value)
            .chain(PAYLOAD.find_iter(&item.value))
        {
            if beacon_continues(&item.value, matched.start(), matched.end()) {
                continue;
            }
            push_keyword(
                &mut keywords,
                &item.value,
                matched.start(),
                matched.end(),
                matched.as_str(),
            );
        }
        for matched in EXECUTABLE.find_iter(&item.value) {
            if executables.len() >= 128 {
                break;
            }
            push_unique_ignore_ascii_case(&mut executables, &clip_match(matched.as_str(), 180));
        }
    }

    Ok(IocSet {
        urls,
        ips,
        domains,
        registry_keys,
        mutexes: mutex_candidates(strings),
        keywords,
        executables,
    })
}

/// `beacon.example.test` stays a domain. The regex crate has no lookahead, so a
/// `beacon` hit is dropped when the next byte keeps the name going.
fn beacon_continues(value: &str, start: usize, end: usize) -> bool {
    let word = &value[start..end];
    if !word.eq_ignore_ascii_case("beacon") && !word.eq_ignore_ascii_case("beacons") {
        return false;
    }
    match value.as_bytes().get(end).copied() {
        Some(next) => next.is_ascii_alphanumeric() || next == b'_' || next == b'.',
        None => false,
    }
}

fn push_keyword(keywords: &mut Vec<String>, value: &str, start: usize, end: usize, raw: &str) {
    if keywords.len() >= 128 {
        return;
    }
    let line = format!(
        "{}: {}",
        canonical_keyword(raw),
        clip_span(value, start, end, 160)
    );
    push_unique(keywords, &line);
}

fn canonical_keyword(raw: &str) -> &'static str {
    let folded = raw
        .trim()
        .trim_end_matches(['=', ':'])
        .chars()
        .map(|ch| match ch {
            ' ' | '-' => '_',
            other => other.to_ascii_lowercase(),
        })
        .collect::<String>();
    if folded.starts_with("passw") || folded == "pwd" {
        "password"
    } else if folded.starts_with("secret") {
        "secret"
    } else if folded.starts_with("api") {
        "api_key"
    } else if folded.starts_with("access") {
        "access_key"
    } else if folded.starts_with("private") {
        "private_key"
    } else if folded.starts_with("credential") {
        "credential"
    } else if folded.starts_with("bearer") {
        "bearer"
    } else if folded.starts_with("authorization") {
        "authorization"
    } else if folded.starts_with("token") {
        "token"
    } else if folded.starts_with("payload") {
        "payload"
    } else if folded.starts_with("shellcode") {
        "shellcode"
    } else if folded.starts_with("meterpreter") {
        "meterpreter"
    } else if folded.starts_with("beacon") {
        "beacon"
    } else if folded.starts_with("implant") {
        "implant"
    } else if folded.starts_with("dropper") {
        "dropper"
    } else if folded.starts_with("stager") {
        "stager"
    } else {
        "keyword"
    }
}

fn clip_match(value: &str, budget: usize) -> String {
    if value.len() <= budget {
        return value.to_string();
    }
    let mut end = budget;
    while end > 0 && !value.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &value[..end])
}

fn clip_span(value: &str, start: usize, end: usize, budget: usize) -> String {
    if value.len() <= budget {
        return value.to_string();
    }
    let half = budget / 2;
    let mut from = start.saturating_sub(half);
    let mut to = end.saturating_add(half).min(value.len());
    while from > 0 && !value.is_char_boundary(from) {
        from -= 1;
    }
    while to < value.len() && !value.is_char_boundary(to) {
        to += 1;
    }
    let mut out = String::new();
    if from > 0 {
        out.push('…');
    }
    out.push_str(&value[from..to]);
    if to < value.len() {
        out.push('…');
    }
    out
}

fn mutex_candidates(strings: &[ExtractedString]) -> Vec<String> {
    let mut mutexes = Vec::new();
    for (index, item) in strings.iter().enumerate() {
        if !MUTEX_APIS.contains(&item.value.as_str()) {
            continue;
        }
        let Some(candidate) = strings.iter().skip(index + 1).find(|next| {
            next.offset > item.offset
                && next.offset - item.offset <= 256
                && plausible_mutex(&next.value)
        }) else {
            continue;
        };
        push_unique(&mut mutexes, &candidate.value);
    }
    mutexes
}

fn plausible_mutex(value: &str) -> bool {
    let len = value.chars().count();
    (4..=120).contains(&len)
        && !MUTEX_APIS.contains(&value)
        && !value.contains("://")
        && !value.to_ascii_lowercase().ends_with(".dll")
        && !value.to_ascii_lowercase().ends_with(".exe")
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', ':', '?', '#']).next()?.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn valid_ipv4(text: &str) -> bool {
    let mut octets = text.split('.');
    for _ in 0..4 {
        let Some(part) = octets.next() else {
            return false;
        };
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) {
            return false;
        }
        if part.parse::<u8>().is_err() {
            return false;
        }
    }
    octets.next().is_none()
}

fn file_extension_name(host: &str) -> bool {
    let Some(tld) = host.rsplit('.').next() else {
        return false;
    };
    FILE_TLDS
        .iter()
        .any(|extension| extension.eq_ignore_ascii_case(tld))
}

fn push_unique(values: &mut Vec<String>, value: &str) {
    if values.iter().all(|existing| existing != value) {
        values.push(value.to_string());
    }
}

fn push_unique_ignore_ascii_case(values: &mut Vec<String>, value: &str) {
    if values
        .iter()
        .all(|existing| !existing.eq_ignore_ascii_case(value))
    {
        values.push(value.to_string());
    }
}
