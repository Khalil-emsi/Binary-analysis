//! Triage: turn a parsed binary into a prioritised, evidence-backed report.

pub mod attack;
pub mod behaviour;
pub mod export;
pub mod hashes;
pub mod hidden;
pub mod iocs;

use serde::Serialize;

use crate::binary::hardening::Check;
use crate::binary::strings::{self, Encoding, FoundString};
use crate::binary::{arch_name, format_name, LoadedBinary};
use crate::severity::Severity;
use behaviour::Finding;
use hashes::Hashes;
use iocs::{Ioc, Text};

/// How soon an analyst should look at the file. Not a malware verdict:
/// static analysis shows what a program could do, not what it does.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Priority {
    None,
    Low,
    Medium,
    High,
}

impl Priority {
    pub fn label(self) -> &'static str {
        match self {
            Priority::None => "none",
            Priority::Low => "low",
            Priority::Medium => "medium",
            Priority::High => "high",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionReport {
    pub name: String,
    pub offset: Option<usize>,
    pub size: u64,
    pub entropy: f64,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// A C function that is easy to misuse, seen in the import table.
#[derive(Debug, Clone, Serialize)]
pub struct RiskyFunction {
    pub name: String,
    pub cwe: &'static str,
    pub note: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub file: String,
    pub size: u64,
    pub format: Option<&'static str>,
    pub arch: Option<String>,
    pub dotnet: bool,
    pub hashes: Hashes,
    pub imphash: Option<String>,
    pub priority: Priority,
    /// 0 to 100, for sorting many files.
    pub score: u32,
    pub findings: Vec<Finding>,
    pub iocs: Vec<Ioc>,
    pub hardening: Vec<Check>,
    pub risky_functions: Vec<RiskyFunction>,
    pub sections: Vec<SectionReport>,
}

pub fn analyze(binary: &LoadedBinary) -> Report {
    // Unparsed files may be scripts, shellcode or damaged PEs: look at both
    // encodings rather than guess.
    let wide = binary.is_pe() || binary.info.is_err();
    let scan = strings::scan(binary.data(), wide);
    analyze_with(binary, &scan.strings)
}

/// Same as [`analyze`], reusing a string scan that was already done.
pub fn analyze_with(binary: &LoadedBinary, found: &[FoundString]) -> Report {
    let data = binary.data();
    let info = binary.info.as_ref().ok();

    let hidden = hidden::find(data, found);
    let texts: Vec<Text> = found
        .iter()
        .map(|s| Text {
            text: &s.text,
            offset: s.offset,
            step: if s.encoding == Encoding::Utf16Le { 2 } else { 1 },
            hidden: None,
        })
        // Decoded text goes through the same checks as visible text.
        .chain(hidden.iter().map(|h| Text {
            text: &h.text,
            offset: h.offset,
            step: 1,
            hidden: Some(&h.method),
        }))
        .collect();

    let sections: Vec<SectionReport> = info
        .map(|i| i.sections.as_slice())
        .unwrap_or_default()
        .iter()
        .map(|s| {
            let bytes = s.file_range.and_then(|(offset, size)| {
                let start = usize::try_from(offset).ok()?.min(data.len());
                let end = start.saturating_add(usize::try_from(size).ok()?).min(data.len());
                Some((start, &data[start..end]))
            });
            SectionReport {
                name: s.name.clone(),
                offset: bytes.map(|(start, _)| start),
                size: s.size,
                entropy: (hashes::entropy(bytes.map_or(&[], |(_, b)| b)) * 100.0).round() / 100.0,
                read: s.read,
                write: s.write,
                execute: s.execute,
            }
        })
        .collect();

    let imports: Vec<&str> = info
        .and_then(|i| i.imports.as_ref().ok())
        .map(|t| t.libraries.iter().flat_map(|l| &l.functions).map(|f| f.name.as_str()).collect())
        .unwrap_or_default();

    let mut iocs = iocs::extract(&texts);
    let mut findings = behaviour::from_hidden(&hidden);
    findings.extend(behaviour::from_network(&iocs));
    findings.extend(behaviour::from_imports(imports.iter().copied()));
    findings.extend(behaviour::from_sections(&sections));
    let (from_strings, artefacts) = behaviour::from_strings(&texts);
    findings.extend(from_strings);
    findings.sort_by_key(|f| std::cmp::Reverse(f.severity));
    iocs.extend(artefacts);
    iocs.sort_by_key(|i| (i.kind, i.offset));

    let score = score(&findings);
    Report {
        file: binary.path.display().to_string(),
        size: binary.size(),
        format: info.map(|i| format_name(i.format)),
        arch: info.map(|i| arch_name(i.arch)),
        dotnet: info.is_some_and(|i| i.dotnet),
        hashes: hashes::hash(data),
        imphash: info.and_then(|i| i.imphash.clone()),
        priority: priority(score),
        score,
        findings,
        iocs,
        hardening: info.map(|i| i.hardening.clone()).unwrap_or_default(),
        risky_functions: risky_functions(&imports),
        sections,
    }
}

fn score(findings: &[Finding]) -> u32 {
    let total: u32 = findings
        .iter()
        .map(|f| match f.severity {
            Severity::Critical => 60,
            Severity::High => 40,
            Severity::Medium => 15,
            Severity::Low => 5,
        })
        .sum();
    total.min(100)
}

/// One strong finding, or three medium ones, puts a file at the top.
fn priority(score: u32) -> Priority {
    match score {
        0 => Priority::None,
        1..=14 => Priority::Low,
        15..=39 => Priority::Medium,
        _ => Priority::High,
    }
}

fn risky_functions(imports: &[&str]) -> Vec<RiskyFunction> {
    let mut out: Vec<RiskyFunction> = Vec::new();
    for name in imports {
        let (cwe, note) = match *name {
            "gets" => ("CWE-242", "cannot be used safely: no size limit"),
            "strcpy" | "strcat" | "sprintf" | "vsprintf" | "stpcpy" | "lstrcpyA" | "lstrcpyW"
            | "lstrcatA" | "lstrcatW" => ("CWE-120", "copies without checking the size"),
            "system" | "popen" | "_popen" | "_wsystem" => ("CWE-78", "runs a shell command"),
            "mktemp" | "tmpnam" | "tempnam" => ("CWE-377", "predictable temporary file name"),
            _ => continue,
        };
        if !out.iter().any(|r| r.name == *name) {
            out.push(RiskyFunction { name: name.to_string(), cwe, note });
        }
    }
    out
}
