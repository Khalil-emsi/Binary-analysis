//! Known vulnerabilities from <https://osv.dev>, the open database behind
//! GitHub, PyPA, RustSec and Go advisories. Only package names and versions
//! leave the machine.

use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::{json, Value};

use super::deps::Dependency;
use super::{Confidence, Finding};
use crate::severity::Severity;

const API: &str = "https://api.osv.dev/v1";
/// Limit set by the OSV API for one batch.
const BATCH: usize = 1000;
const WORKERS: usize = 8;

pub fn check(dependencies: &[Dependency]) -> Result<Vec<Finding>> {
    let agent: ureq::Agent =
        ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(30))).build().into();

    // Step 1: which dependency has which advisories?
    let mut hits: Vec<(&Dependency, Vec<String>)> = Vec::new();
    for chunk in dependencies.chunks(BATCH) {
        let queries: Vec<Value> = chunk
            .iter()
            .map(|d| json!({ "package": { "name": d.name, "ecosystem": d.ecosystem }, "version": d.version }))
            .collect();
        let reply: Value = agent
            .post(format!("{API}/querybatch"))
            .send_json(json!({ "queries": queries }))
            .context("cannot reach osv.dev")?
            .body_mut()
            .read_json()
            .context("unexpected reply from osv.dev")?;
        let Some(results) = reply["results"].as_array().filter(|r| r.len() == chunk.len()) else {
            bail!("unexpected reply from osv.dev");
        };
        for (dependency, result) in chunk.iter().zip(results) {
            let ids: Vec<String> = result["vulns"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v["id"].as_str().map(String::from))
                .collect();
            if !ids.is_empty() {
                hits.push((dependency, ids));
            }
        }
    }

    // Step 2: details, a few at a time.
    let mut ids: Vec<&String> = hits.iter().flat_map(|(_, ids)| ids).collect();
    ids.sort();
    ids.dedup();
    let per_worker = ids.len().div_ceil(WORKERS).max(1);
    let details: HashMap<String, Value> = std::thread::scope(|scope| {
        let workers: Vec<_> = ids
            .chunks(per_worker)
            .map(|chunk| {
                let agent = agent.clone();
                scope.spawn(move || {
                    chunk
                        .iter()
                        .map(|id| {
                            let advisory = agent
                                .get(format!("{API}/vulns/{id}"))
                                .call()
                                .with_context(|| format!("cannot fetch advisory {id}"))?
                                .body_mut()
                                .read_json::<Value>()
                                .with_context(|| format!("cannot read advisory {id}"))?;
                            Ok((id.to_string(), advisory))
                        })
                        .collect::<Result<Vec<_>>>()
                })
            })
            .collect();
        let mut all = HashMap::new();
        for w in workers {
            all.extend(w.join().expect("worker panicked")?);
        }
        Ok::<_, anyhow::Error>(all)
    })?;

    Ok(hits
        .iter()
        .flat_map(|(dependency, ids)| {
            let advisories: Vec<&Value> = ids.iter().filter_map(|id| details.get(id)).collect();
            findings(dependency, &advisories)
        })
        .collect())
}

/// One finding per vulnerability. The same CVE usually has several records
/// (GitHub, PyPA, ...), which name each other as aliases.
fn findings(dependency: &Dependency, advisories: &[&Value]) -> Vec<Finding> {
    let mut groups: BTreeMap<String, Vec<&Value>> = BTreeMap::new();
    for a in advisories {
        // Withdrawn advisories were published by mistake.
        if a["withdrawn"].is_null() {
            groups.entry(best_id(a)).or_default().push(a);
        }
    }

    groups
        .into_iter()
        .map(|(id, records)| {
            let malicious = records.iter().any(|r| r["id"].as_str().is_some_and(|i| i.starts_with("MAL-")));
            let severity = if malicious {
                Some(Severity::Critical)
            } else {
                records.iter().filter_map(|r| severity(r)).max()
            };
            let summary = records
                .iter()
                .filter_map(|r| r["summary"].as_str())
                .find(|s| !s.is_empty())
                .unwrap_or("see advisory");
            let fixed = records.iter().flat_map(|r| fixed_versions(r, dependency)).min_by_key(|v| numeric(v));
            let cwe = records
                .iter()
                .find_map(|r| r["database_specific"]["cwe_ids"][0].as_str())
                .unwrap_or("CWE-1395");
            Finding {
                rule: id.clone(),
                title: format!("{} {}: {summary}", dependency.name, dependency.version),
                // No rating published: show it, without claiming it is urgent.
                severity: severity.unwrap_or(Severity::Medium),
                confidence: Confidence::High,
                cwe: Some(cwe.to_string()),
                path: dependency.path.clone(),
                line: dependency.line,
                snippet: format!("{} {}", dependency.name, dependency.version),
                fix: match (malicious, fixed) {
                    (true, _) => "Known malicious package: remove it and rotate any exposed secrets.".into(),
                    (_, Some(v)) => format!("Upgrade {} to {v} or later.", dependency.name),
                    _ => format!("No fixed version is listed. See https://osv.dev/{id}"),
                },
            }
        })
        .collect()
}

/// Prefer the CVE number: it is what people search for.
fn best_id(advisory: &Value) -> String {
    let id = advisory["id"].as_str().unwrap_or("unknown");
    if id.starts_with("CVE-") {
        return id.to_string();
    }
    advisory["aliases"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .find(|a| a.starts_with("CVE-"))
        .unwrap_or(id)
        .to_string()
}

fn severity(advisory: &Value) -> Option<Severity> {
    match advisory["database_specific"]["severity"].as_str()? {
        "CRITICAL" => Some(Severity::Critical),
        "HIGH" => Some(Severity::High),
        "MODERATE" | "MEDIUM" => Some(Severity::Medium),
        "LOW" => Some(Severity::Low),
        _ => None,
    }
}

/// Fixed versions newer than the one in use.
fn fixed_versions(advisory: &Value, dependency: &Dependency) -> Vec<String> {
    let current = numeric(&dependency.version);
    advisory["affected"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|a| a["package"]["name"].as_str().is_some_and(|n| n.eq_ignore_ascii_case(&dependency.name)))
        .flat_map(|a| a["ranges"].as_array().into_iter().flatten())
        // GIT ranges list commit hashes, which are no use in a manifest.
        .filter(|r| r["type"] != "GIT")
        .flat_map(|r| r["events"].as_array().into_iter().flatten())
        .filter_map(|e| e["fixed"].as_str())
        .filter(|v| numeric(v) > current)
        .map(String::from)
        .collect()
}

/// "1.10.2-rc1" -> [1, 10, 2]: enough to order releases.
fn numeric(version: &str) -> Vec<u64> {
    version
        .split(['-', '+'])
        .next()
        .unwrap_or("")
        .split('.')
        .map(|p| p.chars().take_while(char::is_ascii_digit).collect::<String>().parse().unwrap_or(0))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dependency() -> Dependency {
        Dependency {
            ecosystem: "PyPI",
            name: "flask".into(),
            version: "0.9.0".into(),
            path: "requirements.txt".into(),
            line: 3,
        }
    }

    fn advisory(id: &str, alias: &str, severity: Value, fixed: &[&str]) -> Value {
        let events: Vec<Value> = fixed.iter().map(|f| json!({ "fixed": f })).collect();
        json!({
            "id": id, "aliases": [alias], "summary": "bad", "database_specific": { "severity": severity },
            "affected": [{ "package": { "name": "Flask" }, "ranges": [
                { "type": "GIT", "events": [{ "fixed": "deadbeef" }] },
                { "type": "ECOSYSTEM", "events": events },
            ]}],
        })
    }

    #[test]
    fn merges_records_of_the_same_cve() {
        let a = advisory("GHSA-1", "CVE-2020-1", json!("HIGH"), &["0.10.0", "0.8.5"]);
        let b = advisory("PYSEC-1", "CVE-2020-1", Value::Null, &["1.0.0"]);
        let f = findings(&dependency(), &[&a, &b]);
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].rule, "CVE-2020-1");
        assert_eq!(f[0].severity, Severity::High);
        // 0.8.5 is older than the installed 0.9.0, and 0.10 > 0.9.
        assert_eq!(f[0].fix, "Upgrade flask to 0.10.0 or later.");
    }

    #[test]
    fn handles_malicious_withdrawn_and_unrated() {
        let mal = advisory("MAL-2024-1", "x", Value::Null, &[]);
        assert_eq!(findings(&dependency(), &[&mal])[0].severity, Severity::Critical);
        let mut gone = advisory("GHSA-2", "x", json!("HIGH"), &[]);
        gone["withdrawn"] = json!("2024-01-01T00:00:00Z");
        assert!(findings(&dependency(), &[&gone]).is_empty());
        let plain = advisory("GHSA-3", "x", Value::Null, &[]);
        assert_eq!(findings(&dependency(), &[&plain])[0].severity, Severity::Medium);
    }
}
