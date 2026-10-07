//! External references: the files, URLs, hosts and registry keys a binary
//! points at.
//!
//! This is a filtered, classified view over the string scan rather than a
//! separate parse. A raw strings dump on a real binary is thousands of lines
//! of compiler noise; what an analyst actually wants first is "what does this
//! thing touch outside itself". Answering that is pure pattern matching over
//! the strings we already extracted, so it costs almost nothing.
//!
//! Limitation worth stating: a string that *looks* like a URL is not proof the
//! binary ever requests it — it may be dead data, a certificate subject, or a
//! decoy. And packed or obfuscated samples hide these strings entirely, so an
//! empty panel is not evidence of innocence.

use super::strings::FoundString;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefKind {
    Url,
    Ipv4,
    WindowsPath,
    UnixPath,
    RegistryKey,
    Library,
}

impl RefKind {
    pub fn label(self) -> &'static str {
        match self {
            RefKind::Url => "url",
            RefKind::Ipv4 => "ip",
            RefKind::WindowsPath => "winpath",
            RefKind::UnixPath => "path",
            RefKind::RegistryKey => "registry",
            RefKind::Library => "library",
        }
    }
}

#[derive(Debug, Clone)]
pub struct Reference {
    /// Offset of the first occurrence.
    pub offset: usize,
    pub kind: RefKind,
    pub text: String,
    /// How many times this exact string appears in the file.
    pub count: usize,
    /// Why this reference deserves a second look, if it does.
    pub notable: Option<&'static str>,
}

/// Classify and deduplicate references found in the string scan.
/// Output is grouped by kind, then ordered by first offset within each kind.
pub fn extract(strings: &[FoundString]) -> Vec<Reference> {
    let mut refs: Vec<Reference> = Vec::new();

    for s in strings {
        let text = s.text.trim();
        let Some(kind) = classify(text) else { continue };

        // Same string can appear many times (e.g. once per call site);
        // collapse duplicates and count them instead.
        if let Some(existing) = refs.iter_mut().find(|r| r.text == text) {
            existing.count += 1;
            continue;
        }
        refs.push(Reference {
            offset: s.offset,
            kind,
            notable: note(kind, text),
            text: text.to_string(),
            count: 1,
        });
    }

    // Group by kind so the panel reads as sections, URLs first (most
    // interesting for triage), libraries last (mostly benign).
    refs.sort_by_key(|r| (kind_order(r.kind), r.offset));
    refs
}

fn kind_order(kind: RefKind) -> u8 {
    match kind {
        RefKind::Url => 0,
        RefKind::Ipv4 => 1,
        RefKind::RegistryKey => 2,
        RefKind::WindowsPath => 3,
        RefKind::UnixPath => 4,
        RefKind::Library => 5,
    }
}

fn classify(s: &str) -> Option<RefKind> {
    // 260 is Windows' traditional MAX_PATH; longer strings are almost
    // always prose or binary noise rather than references.
    if s.len() < 5 || s.len() > 260 {
        return None;
    }

    if !s.contains(' ')
        && (s.starts_with("http://") || s.starts_with("https://") || s.starts_with("ftp://"))
    {
        return Some(RefKind::Url);
    }

    // Windows paths and registry keys are checked before the space filter,
    // because real ones frequently contain spaces — "\Start Menu\Programs\
    // Startup" and "\Program Files\" being the obvious examples. Rejecting
    // them on a space would miss the most interesting persistence locations.
    if is_registry_key(s) {
        return Some(RefKind::RegistryKey);
    }
    if is_windows_path(s) {
        return Some(RefKind::WindowsPath);
    }

    // Everything below is a form that legitimately never contains a space,
    // so the filter earns its keep as noise reduction from here on.
    if s.contains(' ') {
        return None;
    }

    if is_ipv4(s) {
        return Some(RefKind::Ipv4);
    }

    if is_library(s) {
        return Some(RefKind::Library);
    }

    // Unix path: absolute, at least two components, no odd characters.
    // Two components avoids matching things like "/w" or format strings.
    if s.starts_with('/')
        && s.matches('/').count() >= 2
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '+' | '~')
        })
    {
        return Some(RefKind::UnixPath);
    }

    None
}

fn is_windows_path(s: &str) -> bool {
    let bytes = s.as_bytes();

    // UNC share: \\server\share
    if s.starts_with("\\\\") && s.len() > 4 {
        return true;
    }

    // Drive-letter path: C:\Windows\System32
    bytes.len() > 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
}

fn is_registry_key(s: &str) -> bool {
    s.starts_with("HKEY_")
        || s.starts_with("HKLM\\")
        || s.starts_with("HKCU\\")
        || s.contains("\\CurrentVersion\\")
        || s.starts_with("SOFTWARE\\")
        || s.starts_with("SYSTEM\\")
}

fn is_library(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    // Shared libraries: name.dll, name.so, name.so.6, name.dylib
    lower.ends_with(".dll")
        || lower.ends_with(".dylib")
        || lower.ends_with(".so")
        || lower
            .rsplit_once(".so.")
            .is_some_and(|(_, rest)| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
}

fn is_ipv4(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    parts.len() == 4
        && parts.iter().all(|p| {
            !p.is_empty() && p.len() <= 3 && p.chars().all(|c| c.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        })
}

/// Triage notes. Same caveat as the import classifier: these direct
/// attention, they don't prove anything.
fn note(kind: RefKind, s: &str) -> Option<&'static str> {
    let lower = s.to_ascii_lowercase();

    match kind {
        RefKind::RegistryKey => {
            if lower.contains("\\run") || lower.contains("runonce") {
                return Some("autorun key — persistence");
            }
            if lower.contains("winlogon") || lower.contains("services") {
                return Some("boot/logon persistence location");
            }
            None
        }
        RefKind::WindowsPath => {
            if lower.contains("\\temp\\") || lower.contains("\\appdata\\") {
                return Some("writable location often used for dropped files");
            }
            if lower.contains("\\startup") {
                return Some("startup folder — persistence");
            }
            if lower.contains("system32") || lower.contains("syswow64") {
                return Some("system directory");
            }
            None
        }
        RefKind::Ipv4 => {
            // Ignore the placeholder addresses that show up in every binary.
            if s == "0.0.0.0" || s == "127.0.0.1" || s == "255.255.255.255" {
                None
            } else {
                Some("hardcoded IP address — possible C2 or update host")
            }
        }
        RefKind::Url => Some("network endpoint"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::strings::Encoding;

    fn found(text: &str, offset: usize) -> FoundString {
        FoundString {
            offset,
            encoding: Encoding::Ascii,
            text: text.to_string(),
        }
    }

    #[test]
    fn classifies_each_kind() {
        assert_eq!(classify("http://evil.example.com/x"), Some(RefKind::Url));
        assert_eq!(classify("192.168.1.50"), Some(RefKind::Ipv4));
        assert_eq!(classify("C:\\Windows\\System32\\cmd.exe"), Some(RefKind::WindowsPath));
        assert_eq!(classify("/usr/lib/ld.so.conf"), Some(RefKind::UnixPath));
        assert_eq!(classify("KERNEL32.dll"), Some(RefKind::Library));
        assert_eq!(
            classify("SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run"),
            Some(RefKind::RegistryKey)
        );
    }

    #[test]
    fn accepts_windows_paths_containing_spaces() {
        // Regression: the Startup folder is the canonical persistence
        // location and its real path contains two spaces.
        let startup = "C:\\Users\\Public\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup";
        assert_eq!(classify(startup), Some(RefKind::WindowsPath));
        assert!(note(RefKind::WindowsPath, startup).is_some());

        assert_eq!(
            classify("C:\\Program Files\\Common Files\\x.dat"),
            Some(RefKind::WindowsPath)
        );
        assert_eq!(classify("\\\\fileserver\\public share"), Some(RefKind::WindowsPath));
    }

    #[test]
    fn rejects_noise() {
        assert_eq!(classify("hello"), None);
        assert_eq!(classify("a/b"), None);
        assert_eq!(classify("some text with spaces/here"), None);
        assert_eq!(classify("/usr/lib with a space"), None);
        assert_eq!(classify("999.999.999.999"), None); // out of range octets
    }

    #[test]
    fn deduplicates_and_counts_repeats() {
        let strings = vec![
            found("http://a.example.com/1", 10),
            found("http://a.example.com/1", 500),
            found("http://b.example.com/2", 900),
        ];
        let refs = extract(&strings);
        assert_eq!(refs.len(), 2);
        let first = refs.iter().find(|r| r.text.ends_with('1')).unwrap();
        assert_eq!(first.count, 2);
        assert_eq!(first.offset, 10, "keeps first occurrence offset");
    }

    #[test]
    fn flags_persistence_and_skips_placeholder_ips() {
        let run_key = extract(&[found(
            "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Run",
            0,
        )]);
        assert!(run_key[0].notable.is_some());

        let loopback = extract(&[found("127.0.0.1", 0)]);
        assert!(loopback[0].notable.is_none());
    }

    #[test]
    fn orders_urls_before_libraries() {
        let refs = extract(&[found("KERNEL32.dll", 0), found("http://x.example.com", 999)]);
        assert_eq!(refs[0].kind, RefKind::Url);
        assert_eq!(refs[1].kind, RefKind::Library);
    }
}
