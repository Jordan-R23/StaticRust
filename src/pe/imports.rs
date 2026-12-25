use serde::Serialize;

use super::Severity;
use crate::Result;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApiClass {
    Memory,
    Injection,
    Execution,
    DynamicResolve,
    Network,
    Registry,
    AntiAnalysis,
    Discovery,
}

impl ApiClass {
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Memory => "Memory",
            Self::Injection => "Process injection",
            Self::Execution => "Execution",
            Self::DynamicResolve => "Dynamic resolve",
            Self::Network => "Network",
            Self::Registry => "Registry",
            Self::AntiAnalysis => "Anti-analysis",
            Self::Discovery => "Discovery",
        }
    }
}

const CLASS_ORDER: [ApiClass; 8] = [
    ApiClass::Injection,
    ApiClass::Memory,
    ApiClass::Execution,
    ApiClass::DynamicResolve,
    ApiClass::Network,
    ApiClass::Registry,
    ApiClass::AntiAnalysis,
    ApiClass::Discovery,
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capability {
    pub name: String,
    pub count: u32,
    pub examples: Vec<String>,
}

pub fn capabilities(imports: &ImportTable, delay_imports: &ImportTable) -> Vec<Capability> {
    CLASS_ORDER
        .into_iter()
        .filter_map(|class| {
            let mut count = 0u32;
            let mut examples = Vec::new();
            collect_class(imports, "", class, &mut count, &mut examples);
            collect_class(
                delay_imports,
                "delay-load ",
                class,
                &mut count,
                &mut examples,
            );
            (count > 0).then(|| Capability {
                name: class.label().to_string(),
                count,
                examples,
            })
        })
        .collect()
}

fn collect_class(
    table: &ImportTable,
    prefix: &str,
    class: ApiClass,
    count: &mut u32,
    examples: &mut Vec<String>,
) {
    for dll in &table.dlls {
        for function in &dll.functions {
            let Some(hit) = &function.suspicious else {
                continue;
            };
            if hit.class != class {
                continue;
            }
            *count = count.saturating_add(1);
            if examples.len() < 4 {
                let symbol = function.name.as_deref().unwrap_or(hit.symbol);
                examples.push(format!("{prefix}{}!{symbol}", dll.name));
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SuspiciousApi {
    pub dll: &'static str,
    pub symbol: &'static str,
    pub class: ApiClass,
    pub severity: Severity,
    pub reason: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mitre: Option<&'static str>,
}

const fn api(
    dll: &'static str,
    symbol: &'static str,
    class: ApiClass,
    severity: Severity,
    reason: &'static str,
) -> SuspiciousApi {
    SuspiciousApi {
        dll,
        symbol,
        class,
        severity,
        reason,
        mitre: None,
    }
}

#[must_use]
pub fn mitre_technique(symbol: &str) -> Option<&'static str> {
    Some(match symbol {
        "VirtualAllocEx"
        | "VirtualProtectEx"
        | "WriteProcessMemory"
        | "ReadProcessMemory"
        | "CreateRemoteThread"
        | "CreateRemoteThreadEx"
        | "OpenProcess"
        | "QueueUserAPC"
        | "NtWriteVirtualMemory"
        | "NtReadVirtualMemory"
        | "NtCreateThreadEx"
        | "RtlCreateUserThread"
        | "NtQueueApcThread"
        | "NtUnmapViewOfSection"
        | "SetWindowsHookExA"
        | "SetWindowsHookExW" => "T1055 Process Injection",
        "CreateProcessA" | "CreateProcessW" | "WinExec" => "T1106 Native API",
        "ShellExecuteA" | "ShellExecuteW" | "ShellExecuteExA" | "ShellExecuteExW" => {
            "T1204 User Execution"
        }
        "LoadLibraryA"
        | "LoadLibraryW"
        | "LoadLibraryExA"
        | "LoadLibraryExW"
        | "GetProcAddress"
        | "LdrLoadDll"
        | "LdrGetProcedureAddress" => "T1129 Shared Modules",
        "InternetOpenA" | "InternetOpenW" | "InternetConnectA" | "InternetConnectW"
        | "InternetOpenUrlA" | "InternetOpenUrlW" | "HttpSendRequestA" | "HttpSendRequestW"
        | "WinHttpOpen" | "WinHttpConnect" | "WinHttpSendRequest" => {
            "T1071 Application Layer Protocol"
        }
        "URLDownloadToFileA" | "URLDownloadToFileW" => "T1105 Ingress Tool Transfer",
        "RegCreateKeyExA" | "RegCreateKeyExW" | "RegSetValueExA" | "RegSetValueExW" => {
            "T1112 Modify Registry"
        }
        "IsDebuggerPresent" | "CheckRemoteDebuggerPresent" | "NtQueryInformationProcess" => {
            "T1622 Debugger Evasion"
        }
        _ => return None,
    })
}

pub const SUSPICIOUS_APIS: &[SuspiciousApi] = &[
    api(
        "kernel32.dll",
        "VirtualAlloc",
        ApiClass::Memory,
        Severity::Medium,
        "allocates memory in the current process; common in benign code",
    ),
    api(
        "kernel32.dll",
        "VirtualAllocEx",
        ApiClass::Memory,
        Severity::High,
        "allocates memory in another process",
    ),
    api(
        "kernel32.dll",
        "VirtualProtect",
        ApiClass::Memory,
        Severity::Medium,
        "changes page protection in the current process",
    ),
    api(
        "kernel32.dll",
        "VirtualProtectEx",
        ApiClass::Memory,
        Severity::High,
        "changes page protection in another process",
    ),
    api(
        "kernel32.dll",
        "WriteProcessMemory",
        ApiClass::Injection,
        Severity::High,
        "writes into another process",
    ),
    api(
        "kernel32.dll",
        "ReadProcessMemory",
        ApiClass::Injection,
        Severity::Medium,
        "reads memory from another process",
    ),
    api(
        "kernel32.dll",
        "CreateRemoteThread",
        ApiClass::Injection,
        Severity::High,
        "starts a thread in another process",
    ),
    api(
        "kernel32.dll",
        "CreateRemoteThreadEx",
        ApiClass::Injection,
        Severity::High,
        "starts a thread in another process",
    ),
    api(
        "kernel32.dll",
        "OpenProcess",
        ApiClass::Injection,
        Severity::Medium,
        "opens a handle to another process",
    ),
    api(
        "kernel32.dll",
        "QueueUserAPC",
        ApiClass::Injection,
        Severity::High,
        "queues an APC to a thread",
    ),
    api(
        "kernel32.dll",
        "ResumeThread",
        ApiClass::Injection,
        Severity::Medium,
        "resumes a suspended thread",
    ),
    api(
        "kernel32.dll",
        "SuspendThread",
        ApiClass::Injection,
        Severity::Low,
        "suspends a thread",
    ),
    api(
        "kernel32.dll",
        "CreateProcessA",
        ApiClass::Execution,
        Severity::Low,
        "creates a process",
    ),
    api(
        "kernel32.dll",
        "CreateProcessW",
        ApiClass::Execution,
        Severity::Low,
        "creates a process",
    ),
    api(
        "kernel32.dll",
        "WinExec",
        ApiClass::Execution,
        Severity::Medium,
        "starts a program from a command line",
    ),
    api(
        "kernel32.dll",
        "LoadLibraryA",
        ApiClass::DynamicResolve,
        Severity::Low,
        "loads a module by name",
    ),
    api(
        "kernel32.dll",
        "LoadLibraryW",
        ApiClass::DynamicResolve,
        Severity::Low,
        "loads a module by name",
    ),
    api(
        "kernel32.dll",
        "LoadLibraryExA",
        ApiClass::DynamicResolve,
        Severity::Low,
        "loads a module by name",
    ),
    api(
        "kernel32.dll",
        "LoadLibraryExW",
        ApiClass::DynamicResolve,
        Severity::Low,
        "loads a module by name",
    ),
    api(
        "kernel32.dll",
        "GetProcAddress",
        ApiClass::DynamicResolve,
        Severity::Low,
        "resolves an export at runtime",
    ),
    api(
        "kernel32.dll",
        "GetModuleHandleA",
        ApiClass::DynamicResolve,
        Severity::Info,
        "looks up a loaded module",
    ),
    api(
        "kernel32.dll",
        "GetModuleHandleW",
        ApiClass::DynamicResolve,
        Severity::Info,
        "looks up a loaded module",
    ),
    api(
        "kernel32.dll",
        "CreateFileMappingA",
        ApiClass::Memory,
        Severity::Low,
        "creates a file mapping object",
    ),
    api(
        "kernel32.dll",
        "CreateFileMappingW",
        ApiClass::Memory,
        Severity::Low,
        "creates a file mapping object",
    ),
    api(
        "kernel32.dll",
        "MapViewOfFile",
        ApiClass::Memory,
        Severity::Low,
        "maps a view of a file",
    ),
    api(
        "kernel32.dll",
        "CreateMutexA",
        ApiClass::Discovery,
        Severity::Info,
        "creates or opens a named mutex",
    ),
    api(
        "kernel32.dll",
        "CreateMutexW",
        ApiClass::Discovery,
        Severity::Info,
        "creates or opens a named mutex",
    ),
    api(
        "kernel32.dll",
        "CreateToolhelp32Snapshot",
        ApiClass::Discovery,
        Severity::Low,
        "snapshots processes or modules",
    ),
    api(
        "kernel32.dll",
        "Process32FirstW",
        ApiClass::Discovery,
        Severity::Low,
        "walks a process snapshot",
    ),
    api(
        "kernel32.dll",
        "Process32NextW",
        ApiClass::Discovery,
        Severity::Low,
        "walks a process snapshot",
    ),
    api(
        "kernel32.dll",
        "IsDebuggerPresent",
        ApiClass::AntiAnalysis,
        Severity::Medium,
        "reads the debugger flag from the PEB",
    ),
    api(
        "kernel32.dll",
        "CheckRemoteDebuggerPresent",
        ApiClass::AntiAnalysis,
        Severity::Medium,
        "queries a remote debugger flag",
    ),
    api(
        "kernel32.dll",
        "OutputDebugStringA",
        ApiClass::AntiAnalysis,
        Severity::Info,
        "sends a string to a debugger",
    ),
    api(
        "ntdll.dll",
        "NtAllocateVirtualMemory",
        ApiClass::Memory,
        Severity::Medium,
        "allocates virtual memory",
    ),
    api(
        "ntdll.dll",
        "NtProtectVirtualMemory",
        ApiClass::Memory,
        Severity::Medium,
        "changes virtual memory protection",
    ),
    api(
        "ntdll.dll",
        "NtWriteVirtualMemory",
        ApiClass::Injection,
        Severity::High,
        "writes virtual memory in a process",
    ),
    api(
        "ntdll.dll",
        "NtReadVirtualMemory",
        ApiClass::Injection,
        Severity::Medium,
        "reads virtual memory from a process",
    ),
    api(
        "ntdll.dll",
        "NtCreateThreadEx",
        ApiClass::Injection,
        Severity::High,
        "creates a thread, including in another process",
    ),
    api(
        "ntdll.dll",
        "RtlCreateUserThread",
        ApiClass::Injection,
        Severity::High,
        "creates a thread in a process",
    ),
    api(
        "ntdll.dll",
        "NtQueueApcThread",
        ApiClass::Injection,
        Severity::High,
        "queues an APC to a thread",
    ),
    api(
        "ntdll.dll",
        "NtUnmapViewOfSection",
        ApiClass::Injection,
        Severity::High,
        "unmaps a section view; seen in process hollowing",
    ),
    api(
        "ntdll.dll",
        "NtResumeThread",
        ApiClass::Injection,
        Severity::Medium,
        "resumes a thread",
    ),
    api(
        "ntdll.dll",
        "NtQueryInformationProcess",
        ApiClass::AntiAnalysis,
        Severity::Medium,
        "queries process information, including debug port",
    ),
    api(
        "ntdll.dll",
        "LdrLoadDll",
        ApiClass::DynamicResolve,
        Severity::Low,
        "loads a module through the loader",
    ),
    api(
        "ntdll.dll",
        "LdrGetProcedureAddress",
        ApiClass::DynamicResolve,
        Severity::Low,
        "resolves a procedure through the loader",
    ),
    api(
        "user32.dll",
        "SetWindowsHookExA",
        ApiClass::Injection,
        Severity::Medium,
        "installs a Windows hook",
    ),
    api(
        "user32.dll",
        "SetWindowsHookExW",
        ApiClass::Injection,
        Severity::Medium,
        "installs a Windows hook",
    ),
    api(
        "wininet.dll",
        "InternetOpenA",
        ApiClass::Network,
        Severity::Low,
        "opens a WinINet session",
    ),
    api(
        "wininet.dll",
        "InternetOpenW",
        ApiClass::Network,
        Severity::Low,
        "opens a WinINet session",
    ),
    api(
        "wininet.dll",
        "InternetConnectA",
        ApiClass::Network,
        Severity::Low,
        "opens a WinINet connection",
    ),
    api(
        "wininet.dll",
        "InternetConnectW",
        ApiClass::Network,
        Severity::Low,
        "opens a WinINet connection",
    ),
    api(
        "wininet.dll",
        "InternetOpenUrlA",
        ApiClass::Network,
        Severity::Medium,
        "opens a URL through WinINet",
    ),
    api(
        "wininet.dll",
        "InternetOpenUrlW",
        ApiClass::Network,
        Severity::Medium,
        "opens a URL through WinINet",
    ),
    api(
        "wininet.dll",
        "HttpSendRequestA",
        ApiClass::Network,
        Severity::Low,
        "sends an HTTP request",
    ),
    api(
        "wininet.dll",
        "HttpSendRequestW",
        ApiClass::Network,
        Severity::Low,
        "sends an HTTP request",
    ),
    api(
        "winhttp.dll",
        "WinHttpOpen",
        ApiClass::Network,
        Severity::Low,
        "opens a WinHTTP session",
    ),
    api(
        "winhttp.dll",
        "WinHttpConnect",
        ApiClass::Network,
        Severity::Low,
        "opens a WinHTTP connection",
    ),
    api(
        "winhttp.dll",
        "WinHttpSendRequest",
        ApiClass::Network,
        Severity::Low,
        "sends a WinHTTP request",
    ),
    api(
        "urlmon.dll",
        "URLDownloadToFileA",
        ApiClass::Network,
        Severity::High,
        "downloads a URL to a file",
    ),
    api(
        "urlmon.dll",
        "URLDownloadToFileW",
        ApiClass::Network,
        Severity::High,
        "downloads a URL to a file",
    ),
    api(
        "advapi32.dll",
        "RegOpenKeyExA",
        ApiClass::Registry,
        Severity::Info,
        "opens a registry key",
    ),
    api(
        "advapi32.dll",
        "RegOpenKeyExW",
        ApiClass::Registry,
        Severity::Info,
        "opens a registry key",
    ),
    api(
        "advapi32.dll",
        "RegCreateKeyExA",
        ApiClass::Registry,
        Severity::Low,
        "creates or opens a registry key",
    ),
    api(
        "advapi32.dll",
        "RegCreateKeyExW",
        ApiClass::Registry,
        Severity::Low,
        "creates or opens a registry key",
    ),
    api(
        "advapi32.dll",
        "RegSetValueExA",
        ApiClass::Registry,
        Severity::Medium,
        "writes a registry value",
    ),
    api(
        "advapi32.dll",
        "RegSetValueExW",
        ApiClass::Registry,
        Severity::Medium,
        "writes a registry value",
    ),
    api(
        "shell32.dll",
        "ShellExecuteA",
        ApiClass::Execution,
        Severity::Medium,
        "asks the shell to open or run a file",
    ),
    api(
        "shell32.dll",
        "ShellExecuteW",
        ApiClass::Execution,
        Severity::Medium,
        "asks the shell to open or run a file",
    ),
    api(
        "shell32.dll",
        "ShellExecuteExA",
        ApiClass::Execution,
        Severity::Medium,
        "asks the shell to open or run a file",
    ),
    api(
        "shell32.dll",
        "ShellExecuteExW",
        ApiClass::Execution,
        Severity::Medium,
        "asks the shell to open or run a file",
    ),
    api(
        "ws2_32.dll",
        "WSAStartup",
        ApiClass::Network,
        Severity::Info,
        "initializes Winsock",
    ),
    api(
        "ws2_32.dll",
        "connect",
        ApiClass::Network,
        Severity::Low,
        "connects a socket",
    ),
    api(
        "ws2_32.dll",
        "send",
        ApiClass::Network,
        Severity::Info,
        "sends bytes on a socket",
    ),
    api(
        "ws2_32.dll",
        "recv",
        ApiClass::Network,
        Severity::Info,
        "receives bytes on a socket",
    ),
];

#[must_use]
pub fn lookup(dll: &str, symbol: &str) -> Option<&'static SuspiciousApi> {
    let wanted = dll_stem(dll);
    SUSPICIOUS_APIS
        .iter()
        .find(|entry| wanted == dll_stem(entry.dll) && entry.symbol == symbol)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportedFunction {
    pub name: Option<String>,
    pub ordinal: Option<u16>,
    /// RVA of the IAT slot. For a delay-load import this is the delay IAT slot, or the name thunk when the IAT RVA is absent.
    pub rva: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub file_offset: Option<u32>,
    pub suspicious: Option<SuspiciousApi>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ImportedDll {
    pub name: String,
    pub functions: Vec<ImportedFunction>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Default)]
pub struct ImportTable {
    pub dlls: Vec<ImportedDll>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ExportedSymbol {
    pub name: Option<String>,
    pub ordinal: u16,
    pub rva: u32,
}

pub fn inspect_imports(bytes: &[u8]) -> Result<(ImportTable, Vec<ExportedSymbol>)> {
    let pe = super::open_pe(bytes)?;
    Ok((import_table(&pe), export_table(&pe)))
}

fn import_table(pe: &goblin::pe::PE<'_>) -> ImportTable {
    let mut dlls: Vec<ImportedDll> = Vec::new();
    for import in &pe.imports {
        let ordinal_only = ordinal_only(import);
        let name = if ordinal_only.is_some() {
            None
        } else {
            Some(import.name.to_string())
        };
        // goblin's `offset` is the IAT slot RVA. `rva` on that struct is the hint/name RVA.
        let rva = u32::try_from(import.offset).unwrap_or(0);
        let function = ImportedFunction {
            suspicious: name.as_deref().and_then(|symbol| {
                let mut hit = lookup(import.dll, symbol).copied()?;
                hit.mitre = mitre_technique(symbol);
                Some(hit)
            }),
            name,
            ordinal: ordinal_only,
            rva,
            file_offset: file_offset_of(pe, rva),
        };
        if let Some(dll) = dlls.iter_mut().find(|dll| dll.name == import.dll) {
            dll.functions.push(function);
        } else {
            dlls.push(ImportedDll {
                name: import.dll.to_string(),
                functions: vec![function],
            });
        }
    }
    ImportTable { dlls }
}

fn file_offset_of(pe: &goblin::pe::PE<'_>, rva: u32) -> Option<u32> {
    if rva == 0 {
        return None;
    }
    for section in &pe.sections {
        let start = section.virtual_address;
        let span = if section.virtual_size > 0 {
            section.virtual_size
        } else {
            section.size_of_raw_data
        };
        if span == 0 || rva < start {
            continue;
        }
        let delta = rva - start;
        if delta >= span || section.size_of_raw_data == 0 || delta >= section.size_of_raw_data {
            continue;
        }
        return Some(section.pointer_to_raw_data.saturating_add(delta));
    }
    None
}

fn ordinal_only(import: &goblin::pe::import::Import<'_>) -> Option<u16> {
    let rest = import.name.strip_prefix("ORDINAL ")?;
    let parsed = rest.parse::<u16>().ok()?;
    (parsed == import.ordinal).then_some(parsed)
}

fn export_table(pe: &goblin::pe::PE<'_>) -> Vec<ExportedSymbol> {
    let Some(data) = &pe.export_data else {
        return Vec::new();
    };
    let base = data.export_directory_table.ordinal_base;
    let mut named = vec![None; data.export_address_table.len()];
    for (name_index, address_index) in data.export_ordinal_table.iter().enumerate() {
        let Some(slot) = named.get_mut(usize::from(*address_index)) else {
            continue;
        };
        *slot = pe
            .exports
            .get(name_index)
            .and_then(|export| export.name)
            .map(str::to_string);
    }
    data.export_address_table
        .iter()
        .enumerate()
        .filter_map(|(index, entry)| {
            let rva = match entry {
                goblin::pe::export::ExportAddressTableEntry::ExportRVA(rva)
                | goblin::pe::export::ExportAddressTableEntry::ForwarderRVA(rva) => *rva,
            };
            if rva == 0 {
                return None;
            }
            let ordinal = u16::try_from(u64::from(base) + index as u64).ok()?;
            Some(ExportedSymbol {
                name: named.get(index).cloned().flatten(),
                ordinal,
                rva,
            })
        })
        .collect()
}

fn dll_stem(name: &str) -> String {
    let file_name = name.rsplit(['\\', '/']).next().unwrap_or(name).trim();
    let mut lower = file_name.to_ascii_lowercase();
    if let Some(stripped) = lower.strip_suffix(".dll") {
        let len = stripped.len();
        lower.truncate(len);
    }
    lower
}
