//! End-to-end checks against the files in `testbed/`.

use std::path::Path;
use std::process::Command;

use binspect::audit::{self, sarif, Confidence, Options};
use binspect::binary::hardening::State;
use binspect::binary::LoadedBinary;
use binspect::triage::iocs::IocKind;
use binspect::triage::{self, export, Priority, Report};

fn report(name: &str) -> Report {
    let path = Path::new("testbed/bin").join(name);
    triage::analyze(&LoadedBinary::load(&path).unwrap())
}

fn values(r: &Report) -> Vec<&str> {
    r.iocs.iter().map(|i| i.value.as_str()).collect()
}

#[test]
fn dropper_is_high_priority_and_its_hidden_url_is_found() {
    // Stripping removes symbols, not behaviour: same result expected.
    for name in ["dropper", "dropper.stripped"] {
        let r = report(name);
        assert_eq!(r.priority, Priority::High);
        assert!(values(&r).contains(&"http://198.51.100.24/stage2.bin"));
        assert!(values(&r).contains(&r"Global\svc_update_2f8a"));
        let techniques = export::technique_ids(&r);
        assert!(techniques.contains(&"T1547.001") && techniques.contains(&"T1027.013"));
    }
}

#[test]
fn beacon_shows_its_servers_but_not_loopback() {
    let r = report("beacon");
    assert_eq!(r.priority, Priority::Medium);
    assert!(values(&r).contains(&"https://203.0.113.9/api/v2/checkin"));
    assert!(!values(&r).contains(&"127.0.0.1"));
}

#[test]
fn control_has_no_findings_and_no_rules() {
    for name in ["control", "control.stripped"] {
        let r = report(name);
        assert_eq!(r.priority, Priority::None);
        assert!(r.findings.is_empty() && r.iocs.is_empty());
        assert!(export::rule_strings(&r).is_empty());
        assert!(export::sigma(&r).is_none());
    }
}

#[test]
fn hardening_of_the_testbed_matches_how_it_was_built() {
    let r = report("beacon");
    let state = |name| r.hardening.iter().find(|c| c.name == name).unwrap().state;
    assert_eq!(state("PIE"), State::No);
    assert_eq!(state("NX"), State::Yes);
    assert_eq!(state("RELRO"), State::Partial);
}

/// The test program itself is a real PE on Windows and a real ELF on Linux.
#[test]
fn own_executable_is_position_independent() {
    let binary = LoadedBinary::load(&std::env::current_exe().unwrap()).unwrap();
    let info = binary.info.as_ref().unwrap();
    let name = if cfg!(windows) { "ASLR" } else { "PIE" };
    let check = info.hardening.iter().find(|c| c.name == name).unwrap();
    assert_eq!(check.state, State::Yes);
    assert_eq!(info.imphash.is_some(), cfg!(windows));
}

/// Every line marked VULNERABLE is reported with its CWE, and nothing else is.
#[test]
fn vulnapp_results_match_its_annotations() {
    let root = Path::new("testbed/vulnapp");
    let audit = audit::scan(root, Options::default()).unwrap();

    for file in ["app.py", "server.js", "parser.c"] {
        let text = std::fs::read_to_string(root.join(file)).unwrap();
        let mut expected: Vec<String> = text
            .lines()
            .filter_map(|l| l.split_once("VULNERABLE:"))
            .flat_map(|(_, note)| note.split(|c: char| !c.is_ascii_alphanumeric() && c != '-'))
            .filter(|w| w.starts_with("CWE-"))
            .map(String::from)
            .collect();
        let mut actual: Vec<String> =
            audit.findings.iter().filter(|f| f.path == file).filter_map(|f| f.cwe.clone()).collect();
        expected.sort();
        actual.sort();
        assert_eq!(actual, expected, "{file}");
    }

    let sql = audit.findings.iter().find(|f| f.rule == "py-sql-injection").unwrap();
    assert_eq!(sql.confidence, Confidence::High, "input is traced through two variables");
    assert_eq!(audit.dependencies, 3);
}

#[test]
fn sarif_points_every_result_at_a_rule() {
    let audit = audit::scan(Path::new("testbed/vulnapp"), Options::default()).unwrap();
    let doc = sarif::build(&audit);
    let run = &doc["runs"][0];
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), audit.findings.len());
    for r in results {
        let index = r["ruleIndex"].as_u64().unwrap() as usize;
        assert_eq!(r["ruleId"], run["tool"]["driver"]["rules"][index]["id"]);
    }
}

#[test]
fn exit_codes_work_for_ci() {
    let code = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_binspect")).args(args).output().unwrap().status.code()
    };
    assert_eq!(code(&["scan", "testbed/vulnapp"]), Some(0));
    assert_eq!(code(&["scan", "testbed/vulnapp", "--fail-on", "high"]), Some(1));
    assert_eq!(code(&["scan", "testbed/vulnapp/requirements.txt", "--fail-on", "low"]), Some(0));
    assert_eq!(code(&["scan", "does-not-exist"]), Some(2));
    assert_eq!(code(&["report", "testbed/bin/control"]), Some(0));
    assert_eq!(code(&["report", "does-not-exist"]), Some(2));
}

#[test]
fn network_rules_target_the_system_the_sample_runs_on() {
    let network = |r: &Report| {
        let rules = export::sigma(r).unwrap();
        rules.split("---\n").find(|d| d.contains("network_connection")).unwrap().to_string()
    };
    let mut r = report("beacon");
    assert!(network(&r).contains("product: linux"));
    r.format = Some("PE");
    assert!(network(&r).contains("product: windows"));
}

#[test]
fn domain_rules_match_subdomains_but_not_lookalikes() {
    let mut r = report("beacon");
    let mut domain = r.iocs[0].clone();
    domain.kind = IocKind::Domain;
    domain.value = "evil.example".into();
    r.iocs.push(domain);
    let rules = export::sigma(&r).unwrap();
    assert!(rules.contains("- query:\n              - 'evil.example'"), "{rules}");
    assert!(rules.contains("- query|endswith:\n              - '.evil.example'"), "{rules}");
}
