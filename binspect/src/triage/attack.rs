//! MITRE ATT&CK techniques used by the findings.
//!
//! IDs, names and tactics follow the ATT&CK data as of December 2026, where
//! "Impair Defenses" (T1562) has been retired in favour of T1685/T1686 and
//! the "Defense Evasion" tactic split into Stealth and Defense Impairment.

use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Technique {
    pub id: &'static str,
    pub name: &'static str,
    /// Primary tactic, spelled as in ATT&CK.
    pub tactic: &'static str,
}

macro_rules! techniques {
    ($($konst:ident = $id:literal, $name:literal, $tactic:literal;)*) => {
        $(pub const $konst: Technique = Technique { id: $id, name: $name, tactic: $tactic };)*
        /// Every technique binspect can report.
        pub const ALL: &[Technique] = &[$($konst),*];
    };
}

techniques! {
    LSASS = "T1003.001", "LSASS Memory", "credential-access";
    SHADOW_FILE = "T1003.008", "/etc/passwd and /etc/shadow", "credential-access";
    FALLBACK = "T1008", "Fallback Channels", "command-and-control";
    PACKING = "T1027.002", "Software Packing", "stealth";
    ENCODED = "T1027.013", "Encrypted/Encoded File", "stealth";
    CRON = "T1053.003", "Cron", "persistence";
    SCHEDULED_TASK = "T1053.005", "Scheduled Task", "persistence";
    INJECTION = "T1055", "Process Injection", "stealth";
    KEYLOGGING = "T1056.001", "Keylogging", "collection";
    PROCESS_DISCOVERY = "T1057", "Process Discovery", "discovery";
    POWERSHELL = "T1059.001", "PowerShell", "execution";
    UNIX_SHELL = "T1059.004", "Unix Shell", "execution";
    WEB_PROTOCOLS = "T1071.001", "Web Protocols", "command-and-control";
    MULTI_HOP_PROXY = "T1090.003", "Multi-hop Proxy", "command-and-control";
    SSH_KEYS = "T1098.004", "SSH Authorized Keys", "persistence";
    TOOL_TRANSFER = "T1105", "Ingress Tool Transfer", "command-and-control";
    TOKEN = "T1134", "Access Token Manipulation", "privilege-escalation";
    INHIBIT_RECOVERY = "T1490", "Inhibit System Recovery", "impact";
    MINING = "T1496.001", "Compute Hijacking", "impact";
    SYSTEMD = "T1543.002", "Systemd Service", "persistence";
    WINDOWS_SERVICE = "T1543.003", "Windows Service", "persistence";
    SHELL_RC = "T1546.004", "Unix Shell Configuration Modification", "persistence";
    AUTOSTART = "T1547.001", "Registry Run Keys / Startup Folder", "persistence";
    WINLOGON = "T1547.004", "Winlogon Helper DLL", "persistence";
    PASSWORD_STORES = "T1555", "Credentials from Password Stores", "credential-access";
    HIDDEN_FILES = "T1564.001", "Hidden Files and Directories", "stealth";
    LD_PRELOAD = "T1574.006", "Dynamic Linker Hijacking", "stealth";
    DEBUGGER_EVASION = "T1622", "Debugger Evasion", "stealth";
    DISABLE_TOOLS = "T1685", "Disable or Modify Tools", "defense-impairment";
    DISABLE_FIREWALL = "T1686", "Disable or Modify System Firewall", "defense-impairment";
}
