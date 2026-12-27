//! SARIF 2.1.0, the format GitHub code scanning and most CI tools read.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{Audit, Finding};
use crate::severity::Severity;

pub fn build(audit: &Audit) -> Value {
    let mut rules: Vec<Value> = Vec::new();
    let mut ids: Vec<&str> = Vec::new();
    let mut results = Vec::new();

    for f in &audit.findings {
        let index = ids.iter().position(|id| *id == f.rule).unwrap_or_else(|| {
            ids.push(&f.rule);
            rules.push(rule(f));
            ids.len() - 1
        });
        results.push(json!({
            "ruleId": f.rule,
            "ruleIndex": index,
            "level": level(f.severity),
            "message": { "text": format!("{}. {}", f.title, f.fix) },
            "locations": [{ "physicalLocation": {
                "artifactLocation": { "uri": encode(&f.path), "uriBaseId": "%SRCROOT%" },
                "region": { "startLine": f.line },
            }}],
            // Lets GitHub recognise the finding after lines move around it.
            "partialFingerprints": { "binspect/v1": fingerprint(f) },
            "properties": { "confidence": f.confidence },
        }));
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": { "driver": {
                "name": "binspect",
                "version": env!("CARGO_PKG_VERSION"),
                "rules": rules,
            }},
            "results": results,
        }],
    })
}

fn rule(f: &Finding) -> Value {
    let mut tags = vec!["security".to_string()];
    if let Some(number) = f.cwe.as_deref().and_then(|c| c.strip_prefix("CWE-")) {
        // The tag format GitHub uses to show the CWE.
        tags.push(format!("external/cwe/cwe-{number:0>3}"));
    }
    json!({
        "id": f.rule,
        "shortDescription": { "text": f.title },
        "help": { "text": f.fix },
        "defaultConfiguration": { "level": level(f.severity) },
        "properties": { "tags": tags, "security-severity": score(f.severity) },
    })
}

fn level(s: Severity) -> &'static str {
    match s {
        Severity::Critical | Severity::High => "error",
        Severity::Medium => "warning",
        Severity::Low => "note",
    }
}

/// GitHub groups by this number: over 9 critical, over 7 high, over 4 medium.
fn score(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "9.5",
        Severity::High => "8.0",
        Severity::Medium => "5.5",
        Severity::Low => "2.0",
    }
}

fn fingerprint(f: &Finding) -> String {
    let digest = Sha256::digest(format!("{}\n{}\n{}", f.rule, f.path, f.snippet));
    crate::triage::hashes::hex(&digest[..16])
}

fn encode(path: &str) -> String {
    path.bytes()
        .map(|b| match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'/' | b'.' | b'_' | b'-' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}
