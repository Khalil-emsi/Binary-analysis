//! Credentials committed to a project.
//!
//! The report never contains the secret itself: a scan log that leaks the
//! password it found would make things worse.

use std::sync::LazyLock;

use regex::Regex;

use super::{Confidence, Finding};
use crate::severity::Severity::{self, Critical, High};

struct Kind {
    id: &'static str,
    title: &'static str,
    severity: Severity,
    /// The secret is capture group 1.
    regex: &'static str,
}

/// Formats issued by one provider: a match is almost certainly real.
const KINDS: &[Kind] = &[
    Kind {
        id: "secret-private-key",
        title: "Private key",
        severity: Critical,
        regex: r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----\s*([A-Za-z0-9+/=]{20,})",
    },
    Kind {
        id: "secret-aws-key",
        title: "AWS access key",
        severity: Critical,
        regex: r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b",
    },
    Kind {
        id: "secret-github-token",
        title: "GitHub token",
        severity: Critical,
        regex: r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b",
    },
    Kind {
        id: "secret-gitlab-token",
        title: "GitLab token",
        severity: Critical,
        regex: r"\b(glpat-[A-Za-z0-9_-]{20,})",
    },
    Kind {
        id: "secret-slack-token",
        title: "Slack token",
        severity: High,
        regex: r"\b(xox[abprs]-[A-Za-z0-9-]{20,})",
    },
    Kind {
        id: "secret-stripe-key",
        title: "Stripe live key",
        severity: Critical,
        regex: r"\b([sr]k_live_[A-Za-z0-9]{20,})\b",
    },
    Kind {
        id: "secret-google-key",
        title: "Google API key",
        severity: High,
        regex: r"\b(AIza[0-9A-Za-z_-]{35})\b",
    },
    Kind {
        id: "secret-ai-key",
        title: "AI provider API key",
        severity: High,
        regex: r"\b(sk-(?:ant|proj)-[A-Za-z0-9_-]{24,})",
    },
];

static COMPILED: LazyLock<Vec<(Regex, &Kind)>> =
    LazyLock::new(|| KINDS.iter().map(|k| (Regex::new(k.regex).unwrap(), k)).collect());

const NAMES: &str = r"(?i)\b[\w.-]*(?:password|passwd|secret|api_?key|access_?key|auth_?token|private_?key|access_?token)[\w-]*";
/// password = "..."   "api_key": "..."   secret => '...'
static QUOTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r#"{NAMES}["']?\s*(?::\s*\w+\s*)?(?:=>|:=|=|:)\s*["']([^"'\s]{{8,128}})["']"#))
        .unwrap()
});
/// DB_PASSWORD=... in .env files, where quotes are optional
static UNQUOTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(r"(?m)^\s*(?:export\s+)?{NAMES}\s*=\s*([^\s\x22'#]{{8,128}})")).unwrap()
});

const PLACEHOLDERS: &[&str] = &[
    "example",
    "changeme",
    "change_me",
    "change-me",
    "your",
    "placeholder",
    "xxxx",
    "dummy",
    "sample",
    "todo",
    "insert",
    "replace",
    "redacted",
    "****",
    "1234567",
    "password",
    "secret",
    "process.env",
    "os.environ",
    "getenv",
    "test",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// `.env` files, where values need no quotes.
    Env,
    Documentation,
    Other,
}

impl FileKind {
    pub fn from_name(name: &str) -> Self {
        let name = name.to_ascii_lowercase();
        if name == ".env" || name.starts_with(".env.") || name.ends_with(".env") {
            FileKind::Env
        } else if [".md", ".rst", ".adoc", ".txt", ".html"].iter().any(|e| name.ends_with(e)) {
            FileKind::Documentation
        } else {
            FileKind::Other
        }
    }
}

/// Returns the findings and the raw secrets, so the caller can hide them in
/// other findings that quote the same line.
///
/// Documentation is full of made-up passwords, so there only real provider
/// tokens count.
pub fn check(text: &str, kind: FileKind) -> (Vec<Finding>, Vec<String>) {
    let mut findings = Vec::new();
    let mut secrets: Vec<String> = Vec::new();
    let mut add = |id: &str, title: &str, severity, confidence, secret: &str, offset: usize| {
        if secrets.iter().any(|s| s == secret) {
            return;
        }
        secrets.push(secret.to_string());
        let line = text[..offset].matches('\n').count() + 1;
        findings.push(Finding {
            rule: id.into(),
            title: title.into(),
            severity,
            confidence,
            cwe: Some("CWE-798".into()),
            path: String::new(),
            line,
            snippet: text.lines().nth(line - 1).unwrap_or("").trim().to_string(),
            fix: "Revoke it now, then load it from the environment. Deleting the line is not \
                  enough: it stays in the git history."
                .into(),
        });
    };

    for (regex, kind) in COMPILED.iter() {
        for c in regex.captures_iter(text) {
            // Documentation keys, such as AWS's own ...EXAMPLE.
            if !c[1].to_ascii_uppercase().contains("EXAMPLE") {
                add(kind.id, kind.title, kind.severity, Confidence::High, &c[1], c.get(1).unwrap().start());
            }
        }
    }

    let quoted = (kind != FileKind::Documentation).then(|| QUOTED.captures_iter(text));
    let unquoted = (kind == FileKind::Env).then(|| UNQUOTED.captures_iter(text));
    for c in quoted.into_iter().flatten().chain(unquoted.into_iter().flatten()) {
        let secret = c.get(1).unwrap();
        if looks_real(secret.as_str()) {
            add(
                "secret-hardcoded",
                "Hard-coded credential",
                High,
                Confidence::Medium,
                secret.as_str(),
                secret.start(),
            );
        }
    }
    (findings, secrets)
}

/// Filters out placeholders, templates and plain words.
fn looks_real(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    if PLACEHOLDERS.iter().any(|p| lower.contains(p)) {
        return false;
    }
    if value.contains(['{', '}', '<', '>', '$', '(', ' ']) || value.contains("://") {
        return false;
    }
    let has_letter = value.chars().any(|c| c.is_ascii_alphabetic());
    let has_other = value.chars().any(|c| !c.is_ascii_alphabetic() && !matches!(c, '_' | '-' | '.' | '/'));
    has_letter && has_other && crate::triage::hashes::entropy(value.as_bytes()) >= 2.8
}

/// Keep enough to recognise which credential it is, never enough to use it.
pub fn redact(text: &str, secrets: &[String]) -> String {
    let mut out = text.to_string();
    for s in secrets {
        let shown: String = s.chars().take(if s.len() >= 16 { 4 } else { 2 }).collect();
        out = out.replace(s.as_str(), &format!("{shown}…[redacted]"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids(text: &str) -> Vec<String> {
        check(text, FileKind::Other).0.into_iter().map(|f| f.rule).collect()
    }

    // Built at run time so this file does not itself look like a leak.
    fn join(parts: &[&str]) -> String {
        parts.concat()
    }

    #[test]
    fn finds_provider_tokens() {
        let body = "a1B2c3D4e5F6g7H8i9J0a1B2c3D4e5F6g7H8i9J0";
        for (text, id) in [
            (join(&["AK", "IA", "Q3EGRTZ7YWKP5XMN"]), "secret-aws-key"),
            (join(&["gh", "p_", body]), "secret-github-token"),
            (join(&["xo", "xb-", body]), "secret-slack-token"),
            (join(&["sk", "_live_", body]), "secret-stripe-key"),
            (join(&["-----BEGIN RSA PRIV", "ATE KEY-----\n", body]), "secret-private-key"),
        ] {
            assert_eq!(ids(&text), [id]);
        }
    }

    #[test]
    fn finds_hardcoded_passwords_but_not_placeholders() {
        assert_eq!(ids(r#"DB_PASSWORD = "Tr0ub4dor&3x""#), ["secret-hardcoded"]);
        assert_eq!(ids(r#"{"apiKey": "9f8a7b6c5d4e3f2a"}"#), ["secret-hardcoded"]);
        for text in [
            r#"password = "changeme123""#,
            r#"password = os.environ["DB_PASSWORD"]"#,
            r#"password = "${DB_PASSWORD}""#,
            r#"password_field = "user_password_input""#,
            r#"secret_name = "production/database/main""#,
            r#"password = """#,
            "AKIAIOSFODNN7EXAMPLE",
        ] {
            assert!(ids(text).is_empty(), "{text}");
        }
    }

    #[test]
    fn env_files_do_not_need_quotes() {
        let text = "PORT=8080\nDB_PASSWORD=k9Xq2LmP7w\n";
        assert!(check(text, FileKind::Other).0.is_empty());
        let (f, _) = check(text, FileKind::from_name(".env.local"));
        assert_eq!((f.len(), f[0].line), (1, 2));
    }

    #[test]
    fn redaction_hides_the_value() {
        let text = r#"password = "Tr0ub4dor&3x""#;
        assert!(check(text, FileKind::from_name("README.md")).0.is_empty());
        let (_, secrets) = check(text, FileKind::Other);
        assert_eq!(redact(text, &secrets), r#"password = "Tr…[redacted]""#);
    }
}
