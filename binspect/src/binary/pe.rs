//! Import and export tables.
//!
//! Primarily a PE feature: on Windows, a binary's imports are the clearest
//! static signal of intent, because almost anything interesting requires a
//! documented API call. A binary importing `VirtualAllocEx` +
//! `WriteProcessMemory` + `CreateRemoteThread` is doing process injection,
//! and you can see that without running it. That's why this panel matters
//! for triage.
//!
//! `object` exposes imports/exports for ELF too (shared-library deps), so
//! this module is not strictly PE-only — but the suspicious-API knowledge
//! base below is Win32-specific.

use object::{Object, ObjectSection};

#[derive(Debug, Clone)]
pub struct ImportEntry {
    pub name: String,
    /// Why this API is noteworthy, if it is.
    pub suspicion: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct ImportedLibrary {
    pub name: String,
    pub functions: Vec<ImportEntry>,
}

#[derive(Debug, Clone)]
pub struct ExportEntry {
    pub name: String,
    pub addr: u64,
}

#[derive(Debug, Default, Clone)]
pub struct ImportExportTable {
    pub libraries: Vec<ImportedLibrary>,
    pub exports: Vec<ExportEntry>,
}

impl ImportExportTable {
    pub fn total_imports(&self) -> usize {
        self.libraries.iter().map(|l| l.functions.len()).sum()
    }

    pub fn suspicious_count(&self) -> usize {
        self.libraries
            .iter()
            .flat_map(|l| &l.functions)
            .filter(|f| f.suspicion.is_some())
            .count()
    }
}

/// Extract imports (grouped by library) and exports.
pub fn extract(obj: &object::File) -> Result<ImportExportTable, String> {
    let mut table = ImportExportTable::default();

    let imports = obj.imports().map_err(|e| e.to_string())?;
    for import in imports {
        let lib = String::from_utf8_lossy(import.library()).into_owned();
        let name = String::from_utf8_lossy(import.name()).into_owned();

        // Group under the owning library, preserving first-seen order.
        let entry = ImportEntry {
            suspicion: classify(&name),
            name,
        };
        match table.libraries.iter_mut().find(|l| l.name == lib) {
            Some(existing) => existing.functions.push(entry),
            None => table.libraries.push(ImportedLibrary {
                name: lib,
                functions: vec![entry],
            }),
        }
    }

    for export in obj.exports().map_err(|e| e.to_string())? {
        table.exports.push(ExportEntry {
            name: String::from_utf8_lossy(export.name()).into_owned(),
            addr: export.address(),
        });
    }

    Ok(table)
}

/// True when the file has a section suggesting import data is present.
/// Used only to phrase the "nothing here" message accurately.
pub fn has_import_section(obj: &object::File) -> bool {
    obj.sections()
        .any(|s| matches!(s.name(), Ok(".idata") | Ok(".rdata")))
}

/// Flag Win32 APIs commonly abused by malware, with the reason shown in the
/// UI. This is a triage heuristic, NOT a verdict: packers, installers, AV
/// products and debuggers legitimately import all of these. The value is in
/// directing attention, and combinations matter more than single hits.
fn classify(name: &str) -> Option<&'static str> {
    // Trailing A/W (ANSI/wide) variants map to the same base API.
    let base = name
        .strip_suffix('A')
        .or_else(|| name.strip_suffix('W'))
        .unwrap_or(name);

    let reason = match base {
        // Process injection
        "VirtualAllocEx" | "VirtualProtectEx" | "WriteProcessMemory" | "ReadProcessMemory" => {
            "writes memory in another process"
        }
        "CreateRemoteThread" | "CreateRemoteThreadEx" | "RtlCreateUserThread"
        | "QueueUserAPC" | "SetThreadContext" => "starts execution in another process",
        "OpenProcess" | "NtOpenProcess" => "opens a handle to another process",

        // Shellcode / self-modifying code
        "VirtualAlloc" | "VirtualProtect" | "NtProtectVirtualMemory" => {
            "allocates or re-marks memory executable"
        }

        // Dynamic API resolution — hides real imports from static analysis
        "LoadLibrary" | "LoadLibraryEx" | "GetProcAddress" | "LdrLoadDll" => {
            "resolves APIs at runtime, hiding them from this table"
        }

        // Persistence
        "RegSetValueEx" | "RegCreateKeyEx" => "writes registry (persistence)",
        "CreateService" | "StartService" | "OpenSCManager" => "installs or starts a service",
        "CreateFileMapping" | "MapViewOfFile" => "maps a file into memory",

        // Anti-analysis
        "IsDebuggerPresent" | "CheckRemoteDebuggerPresent" | "NtQueryInformationProcess"
        | "OutputDebugString" => "checks for a debugger (anti-analysis)",
        "GetTickCount" | "QueryPerformanceCounter" => "timing check (possible anti-analysis)",

        // Credential / input theft
        "SetWindowsHookEx" | "GetAsyncKeyState" | "GetKeyState" | "GetForegroundWindow" => {
            "captures keystrokes or window focus"
        }
        "CryptUnprotectData" => "decrypts stored Windows credentials",

        // Network
        "InternetOpen" | "InternetOpenUrl" | "InternetReadFile" | "HttpSendRequest"
        | "URLDownloadToFile" | "WinHttpOpen" | "WinHttpSendRequest" => {
            "downloads from the network"
        }
        "socket" | "connect" | "send" | "recv" | "WSAStartup" => "raw socket networking",

        // Execution
        "CreateProcess" | "ShellExecute" | "ShellExecuteEx" | "WinExec" | "system" => {
            "launches another program"
        }
        "CreateToolhelp32Snapshot" | "Process32Next" | "Process32First" => {
            "enumerates running processes"
        }

        // Privilege
        "AdjustTokenPrivileges" | "OpenProcessToken" | "LookupPrivilegeValue" => {
            "adjusts process privileges"
        }

        _ => return None,
    };
    Some(reason)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_injection_apis() {
        assert!(classify("WriteProcessMemory").is_some());
        assert!(classify("CreateRemoteThread").is_some());
    }

    #[test]
    fn normalizes_ansi_and_wide_suffixes() {
        // CreateProcessA/W/base must all resolve to the same reason.
        let base = classify("CreateProcess");
        assert!(base.is_some());
        assert_eq!(classify("CreateProcessA"), base);
        assert_eq!(classify("CreateProcessW"), base);
    }

    #[test]
    fn leaves_benign_apis_unflagged() {
        assert!(classify("GetStdHandle").is_none());
        assert!(classify("memcpy").is_none());
    }

    #[test]
    fn counts_only_flagged_functions() {
        let table = ImportExportTable {
            libraries: vec![ImportedLibrary {
                name: "KERNEL32.dll".into(),
                functions: vec![
                    ImportEntry { name: "VirtualAllocEx".into(), suspicion: classify("VirtualAllocEx") },
                    ImportEntry { name: "GetStdHandle".into(), suspicion: classify("GetStdHandle") },
                ],
            }],
            exports: vec![],
        };
        assert_eq!(table.total_imports(), 2);
        assert_eq!(table.suspicious_count(), 1);
    }
}
