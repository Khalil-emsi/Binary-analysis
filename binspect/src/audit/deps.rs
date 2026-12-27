//! Exact dependency versions from lock files and pinned requirements.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dependency {
    /// Ecosystem name as used by OSV.
    pub ecosystem: &'static str,
    pub name: String,
    pub version: String,
    pub path: String,
    pub line: usize,
}

pub fn is_manifest(name: &str) -> bool {
    matches!(name, "Cargo.lock" | "package-lock.json" | "poetry.lock" | "uv.lock" | "go.mod")
        || (name.starts_with("requirements") && name.ends_with(".txt"))
}

pub fn parse(name: &str, path: &str, text: &str) -> Vec<Dependency> {
    let found = match name {
        "Cargo.lock" => lock_packages("crates.io", text),
        "poetry.lock" | "uv.lock" => lock_packages("PyPI", text),
        "package-lock.json" => npm(text),
        "go.mod" => go(text),
        _ => requirements(text),
    };
    let mut out: Vec<Dependency> = Vec::new();
    for (ecosystem, name, version, line) in found {
        if !out.iter().any(|d| d.name == name && d.version == version) {
            out.push(Dependency { ecosystem, name, version, path: path.to_string(), line });
        }
    }
    out
}

type Found = (&'static str, String, String, usize);

/// `[[package]]` tables, the format shared by Cargo, Poetry and uv.
fn lock_packages(ecosystem: &'static str, text: &str) -> Vec<Found> {
    let mut out = Vec::new();
    for block in text.split("[[package]]").skip(1) {
        let block = block.split("\n[").next().unwrap_or(block);
        let field = |key: &str| {
            block.lines().find_map(|l| {
                let (k, v) = l.split_once('=')?;
                (k.trim() == key).then(|| v.trim().trim_matches('"').to_string())
            })
        };
        // In Cargo.lock, a package without a source is the project itself.
        if ecosystem == "crates.io" && !field("source").is_some_and(|s| s.starts_with("registry+")) {
            continue;
        }
        if let (Some(name), Some(version)) = (field("name"), field("version")) {
            let offset = block.as_ptr() as usize - text.as_ptr() as usize;
            let line = text[..offset].matches('\n').count() + 2;
            out.push((ecosystem, name, version, line));
        }
    }
    out
}

fn npm(text: &str) -> Vec<Found> {
    let Ok(json) = serde_json::from_str::<Value>(text) else { return Vec::new() };
    let line_of = |key: &str| {
        let quoted = format!("\"{key}\": {{");
        text.find(&quoted).map_or(1, |p| text[..p].matches('\n').count() + 1)
    };
    let mut out = Vec::new();

    if let Some(packages) = json["packages"].as_object() {
        // "node_modules/a/node_modules/@scope/b" -> "@scope/b"
        for (key, p) in packages {
            let Some((_, name)) = key.rsplit_once("node_modules/") else { continue };
            if let Some(version) = p["version"].as_str() {
                out.push(("npm", name.to_string(), version.to_string(), line_of(key)));
            }
        }
    } else {
        let mut queue = vec![&json["dependencies"]];
        while let Some(level) = queue.pop() {
            for (name, p) in level.as_object().into_iter().flatten() {
                if let Some(version) = p["version"].as_str() {
                    out.push(("npm", name.clone(), version.to_string(), line_of(name)));
                }
                queue.push(&p["dependencies"]);
            }
        }
    }
    out
}

fn requirements(text: &str) -> Vec<Found> {
    static PIN: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\s*([A-Za-z0-9][\w.-]*)\s*(?:\[[^\]]*\])?\s*={2,3}\s*([\w.!+-]+)").unwrap()
    });
    text.lines()
        .enumerate()
        .filter_map(|(i, l)| {
            let c = PIN.captures(l)?;
            let name = c[1].to_ascii_lowercase().replace(['_', '.'], "-");
            Some(("PyPI", name, c[2].to_string(), i + 1))
        })
        .collect()
}

fn go(text: &str) -> Vec<Found> {
    static REQUIRE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^\s*(?:require\s+)?([\w.-]+\.[\w.-]+/\S+)\s+v(\d\S*)").unwrap());
    text.lines()
        .enumerate()
        .filter(|(_, l)| !l.contains("=>"))
        .filter_map(|(i, l)| {
            let c = REQUIRE.captures(l)?;
            Some(("Go", c[1].to_string(), c[2].trim_end_matches("+incompatible").to_string(), i + 1))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(name: &str, text: &str) -> Vec<(String, String, usize)> {
        parse(name, name, text).into_iter().map(|d| (d.name, d.version, d.line)).collect()
    }
    fn dep(n: &str, v: &str, l: usize) -> (String, String, usize) {
        (n.into(), v.into(), l)
    }

    #[test]
    fn reads_cargo_lock_without_the_project_itself() {
        let text = "version = 4\n\n[[package]]\nname = \"me\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"serde\"\nversion = \"1.0.1\"\nsource = \"registry+https://x\"\n";
        assert_eq!(pairs("Cargo.lock", text), [dep("serde", "1.0.1", 8)]);
    }

    #[test]
    fn reads_npm_v3_and_v1() {
        let v3 = "{\"packages\": {\"\": {\"version\": \"1.0.0\"},\n\"node_modules/a/node_modules/@s/b\": {\"version\": \"2.0.0\"}}}";
        assert_eq!(pairs("package-lock.json", v3), [dep("@s/b", "2.0.0", 2)]);
        let v1 = "{\"dependencies\": {\"a\": {\"version\": \"1.0.0\", \"dependencies\": {\"b\": {\"version\": \"3.0.0\"}}}}}";
        assert_eq!(pairs("package-lock.json", v1).len(), 2);
        assert!(pairs("package-lock.json", "not json").is_empty());
    }

    #[test]
    fn reads_only_pinned_requirements() {
        let text = "# comment\nFlask==0.12\nrequests>=2\nzope.interface[x] == 5.0 ; python_version > '3'\n";
        assert_eq!(
            pairs("requirements.txt", text),
            [dep("flask", "0.12", 2), dep("zope-interface", "5.0", 4)]
        );
    }

    #[test]
    fn reads_go_mod() {
        let text = "module example.com/me\nrequire (\n\tgolang.org/x/text v0.3.0 // indirect\n)\nreplace a.b/c => d.e/f v1.0.0\n";
        assert_eq!(pairs("go.mod", text), [dep("golang.org/x/text", "0.3.0", 3)]);
    }
}
