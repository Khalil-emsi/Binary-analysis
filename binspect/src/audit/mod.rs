//! Source audit: vulnerable code, leaked secrets and dependencies with known
//! vulnerabilities, for a file or a whole project.

pub mod deps;
pub mod flow;
pub mod osv;
pub mod rules;
pub mod sarif;
pub mod secrets;
pub mod source;

use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::Serialize;

use crate::severity::Severity;
use deps::Dependency;
use source::{Lang, Source};

/// How sure binspect is that the finding is real.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Confidence {
    /// A risky call receives a variable of unknown origin.
    Low,
    /// The value is assembled from a variable.
    Medium,
    /// User input was traced to the call, or the call is always unsafe.
    High,
}

impl Confidence {
    pub fn label(self) -> &'static str {
        match self {
            Confidence::Low => "low",
            Confidence::Medium => "medium",
            Confidence::High => "high",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Finding {
    pub rule: String,
    pub title: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub cwe: Option<String>,
    /// Relative to the scanned folder, with forward slashes.
    pub path: String,
    pub line: usize,
    pub snippet: String,
    pub fix: String,
}

#[derive(Debug, Default, Serialize)]
pub struct Audit {
    pub root: String,
    pub files_scanned: usize,
    /// Test files left out (see [`Options::include_tests`]).
    pub test_files_skipped: usize,
    /// Too large or minified to analyse.
    pub large_files_skipped: usize,
    pub dependencies: usize,
    /// Whether dependencies were checked against the OSV database.
    pub dependencies_checked: bool,
    /// Problems that make the result incomplete.
    pub warnings: Vec<String>,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Default, Clone, Copy)]
pub struct Options {
    /// Look dependencies up on osv.dev. Sends package names and versions only.
    pub online: bool,
    pub include_tests: bool,
}

const MAX_FILE_SIZE: u64 = 1024 * 1024;
/// A line this long means generated or minified code.
const MAX_LINE: usize = 1000;

const SKIPPED_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    "node_modules",
    "bower_components",
    "target",
    "dist",
    "build",
    "out",
    "vendor",
    "venv",
    ".venv",
    "env",
    "__pycache__",
    "site-packages",
    ".tox",
    ".next",
    ".nuxt",
    ".gradle",
    ".idea",
    ".vscode",
    "coverage",
];
const TEST_DIRS: &[&str] = &["test", "tests", "__tests__", "spec", "specs", "testdata", "fixtures", "e2e"];

pub fn scan(root: &Path, options: Options) -> Result<Audit> {
    let mut files = Vec::new();
    if root.is_file() {
        files.push(root.to_path_buf());
    } else {
        fs::read_dir(root).with_context(|| format!("cannot read {}", root.display()))?;
        walk(root, &mut files);
    }

    let mut audit = Audit { root: root.display().to_string(), ..Audit::default() };
    let mut dependencies: Vec<Dependency> = Vec::new();

    for file in &files {
        let relative = match file.strip_prefix(root) {
            Ok(p) if !p.as_os_str().is_empty() => p,
            _ => Path::new(file.file_name().unwrap_or(file.as_os_str())),
        };
        let shown = relative.to_string_lossy().replace('\\', "/");
        let name = shown.rsplit('/').next().unwrap_or(&shown).to_string();

        if deps::is_manifest(&name) {
            match fs::read_to_string(file) {
                Ok(text) => dependencies.extend(deps::parse(&name, &shown, &text)),
                Err(e) => audit.warnings.push(format!("cannot read {shown}: {e}")),
            }
            continue;
        }
        if !options.include_tests && is_test(&shown) {
            audit.test_files_skipped += 1;
            continue;
        }
        if fs::metadata(file).is_ok_and(|m| m.len() > MAX_FILE_SIZE) {
            audit.large_files_skipped += usize::from(Lang::from_path(file).is_some());
            continue;
        }
        let bytes = match fs::read(file) {
            Ok(b) => b,
            Err(e) => {
                audit.warnings.push(format!("cannot read {shown}: {e}"));
                continue;
            }
        };
        if bytes[..bytes.len().min(8000)].contains(&0) {
            continue; // binary
        }
        let text = String::from_utf8_lossy(&bytes).into_owned();
        if Lang::from_path(file).is_some() && text.lines().any(|l| l.len() > MAX_LINE) {
            audit.large_files_skipped += 1;
            continue;
        }
        audit.files_scanned += 1;
        audit.findings.extend(scan_text(&shown, text));
    }

    audit.dependencies = dependencies.len();
    if options.online && !dependencies.is_empty() {
        match osv::check(&dependencies) {
            Ok(found) => {
                audit.dependencies_checked = true;
                audit.findings.extend(found);
            }
            Err(e) => audit.warnings.push(format!("dependencies were NOT checked: {e:#}")),
        }
    }

    audit.findings.sort_by(|a, b| {
        (b.severity, b.confidence, &a.path, a.line).cmp(&(a.severity, a.confidence, &b.path, b.line))
    });
    Ok(audit)
}

/// Scan one file's content. `path` is used for its extension and in results.
pub fn scan_text(path: &str, text: String) -> Vec<Finding> {
    let name = path.rsplit('/').next().unwrap_or(path);

    let (mut findings, found_secrets) = secrets::check(&text, secrets::FileKind::from_name(name));
    let ignored: Vec<bool> = text.lines().map(|l| l.contains("binspect:ignore")).collect();
    if let Some(lang) = Lang::from_path(Path::new(path)) {
        findings.extend(rules::check(&Source::new(lang, text)));
    }

    // A marker silences its own line and the one below it.
    findings.retain(|f| {
        let marked = |line: usize| ignored.get(line).copied().unwrap_or(false);
        !(marked(f.line - 1) || f.line >= 2 && marked(f.line - 2))
    });
    for f in &mut findings {
        f.path = path.to_string();
        f.snippet = shorten(&secrets::redact(&f.snippet, &found_secrets));
    }
    findings
}

fn shorten(s: &str) -> String {
    const MAX: usize = 160;
    if s.chars().count() <= MAX {
        return s.to_string();
    }
    s.chars().take(MAX - 1).chain(['…']).collect()
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|e| e.file_name());
    for e in entries {
        // file_type() does not follow links, so a link cycle cannot trap us.
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() {
            if !SKIPPED_DIRS.contains(&&*e.file_name().to_string_lossy()) {
                walk(&e.path(), out);
            }
        } else if kind.is_file() {
            out.push(e.path());
        }
    }
}

fn is_test(path: &str) -> bool {
    let mut parts = path.split('/').rev();
    let name = parts.next().unwrap_or("");
    parts.any(|d| TEST_DIRS.contains(&d))
        || name.starts_with("test_")
        || name.contains("_test.")
        || name.contains(".test.")
        || name.contains(".spec.")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ignore_marker_silences_one_place() {
        let code = "eval(x)  # binspect:ignore\n\n# binspect:ignore - reviewed\neval(x)\neval(x)\n";
        let lines: Vec<_> = scan_text("a.py", code.into()).iter().map(|f| f.line).collect();
        assert_eq!(lines, [5]);
    }

    #[test]
    fn a_secret_never_appears_in_any_snippet() {
        let secret = "Tr0ub4dor&3x";
        let code = format!("os.system('login ' + user); password = \"{secret}\"\n");
        let findings = scan_text("a.py", code);
        assert_eq!(findings.len(), 2);
        assert!(findings.iter().all(|f| !f.snippet.contains(secret)));
    }

    #[test]
    fn recognises_test_files() {
        for p in ["tests/a.py", "src/__tests__/a.js", "test_a.py", "a_test.go", "a.spec.ts"] {
            assert!(is_test(p), "{p}");
        }
        for p in ["src/a.py", "contest/a.py", "latest.js", "attestation.go"] {
            assert!(!is_test(p), "{p}");
        }
    }
}
