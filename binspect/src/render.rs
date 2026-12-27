//! Text output of triage reports and audits.

use std::fmt::Write;

use crate::audit::Audit;
use crate::binary::hardening::State;
use crate::severity::Severity;
use crate::triage::{export, Priority, Report};

/// Writes ANSI colours only when they are wanted.
#[derive(Clone, Copy)]
pub struct Style {
    pub color: bool,
}

impl Style {
    fn paint(self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }
    fn bold(self, t: &str) -> String {
        self.paint("1", t)
    }
    fn dim(self, t: &str) -> String {
        self.paint("2", t)
    }
    fn severity(self, s: Severity) -> String {
        let code = match s {
            Severity::Critical => "1;35",
            Severity::High => "1;31",
            Severity::Medium => "33",
            Severity::Low => "36",
        };
        self.paint(code, &format!("{:<8}", s.label().to_uppercase()))
    }
    fn priority(self, p: Priority) -> String {
        let code = match p {
            Priority::High => "1;31",
            Priority::Medium => "33",
            Priority::Low => "36",
            Priority::None => "32",
        };
        self.paint(code, &format!("{:<6}", p.label().to_uppercase()))
    }
}

/// File names and source lines come from untrusted input. Control characters
/// in them could move the cursor or rewrite what the analyst sees.
fn safe(s: &str) -> String {
    s.chars().map(|c| if c.is_control() { '\u{fffd}' } else { c }).collect()
}

pub fn report(r: &Report, style: Style) -> String {
    let mut o = String::new();
    let kind = match (r.format, &r.arch) {
        (Some(f), Some(a)) if r.dotnet => format!("{f} {a}, .NET"),
        (Some(f), Some(a)) => format!("{f} {a}"),
        _ => "unrecognised format, strings only".into(),
    };
    let _ =
        writeln!(o, "{}  {}", style.bold(&safe(&r.file)), style.dim(&format!("{kind}, {} bytes", r.size)));
    let _ = writeln!(o, "  SHA-256   {}", r.hashes.sha256);
    let _ = writeln!(o, "  MD5       {}", r.hashes.md5);
    if let Some(h) = &r.imphash {
        let _ = writeln!(o, "  Imphash   {h}");
    }
    let _ = writeln!(
        o,
        "  Priority  {} score {}/100, {} finding{}",
        style.priority(r.priority),
        r.score,
        r.findings.len(),
        plural(r.findings.len())
    );

    if !r.findings.is_empty() {
        let _ = writeln!(o, "\n{}", style.bold("FINDINGS"));
    }
    for f in &r.findings {
        let technique = f.technique.map_or(String::new(), |t| format!("{} {}", t.id, t.name));
        let _ = writeln!(o, "  {} {}  {}", style.severity(f.severity), f.title, style.dim(&technique));
        let _ = writeln!(o, "           {}", style.dim(f.why));
        for e in &f.evidence {
            let at = e.offset.map_or(String::new(), |x| format!("0x{x:06x}  "));
            let _ = writeln!(o, "           {}{}", style.dim(&at), clip(&safe(&e.text), 110));
        }
    }

    if !r.iocs.is_empty() {
        let _ = writeln!(o, "\n{}", style.bold("INDICATORS (defanged)"));
        for i in &r.iocs {
            let hidden = i.hidden.as_ref().map_or(String::new(), |h| format!("  hidden: {h}"));
            let _ = writeln!(o, "  {:<9} {}{}", i.kind.label(), safe(&i.defanged), style.dim(&hidden));
        }
    }

    if !r.hardening.is_empty() {
        let _ = writeln!(o, "\n{}", style.bold("HARDENING"));
        for c in &r.hardening {
            let (code, word) = match c.state {
                State::Yes => ("32", "yes"),
                State::Partial => ("33", "partial"),
                State::No => ("31", "no"),
                State::Unknown => ("2", "unknown"),
            };
            let _ = writeln!(
                o,
                "  {:<14} {} {}",
                c.name,
                style.paint(code, &format!("{word:<8}")),
                style.dim(c.note)
            );
        }
    }
    if !r.risky_functions.is_empty() {
        let _ = writeln!(o, "\n{}", style.bold("RISKY FUNCTIONS"));
        for f in &r.risky_functions {
            let _ = writeln!(o, "  {:<14} {:<8} {}", safe(&f.name), f.cwe, style.dim(f.note));
        }
    }
    o
}

/// One line per file, most urgent first.
pub fn summary(reports: &[Report], style: Style) -> String {
    let mut o = String::new();
    let _ = writeln!(o, "{}", style.bold("PRIORITY  SCORE  FILE                            TECHNIQUES"));
    for r in reports {
        let ids = export::technique_ids(r);
        let _ = writeln!(
            o,
            "{}    {:>5}  {:<30}  {}",
            style.priority(r.priority),
            r.score,
            clip(&safe(&export::base_name(&r.file)), 30),
            clip(&ids.join(" "), 60)
        );
    }
    o
}

pub fn audit(a: &Audit, style: Style) -> String {
    let mut o = String::new();
    for f in &a.findings {
        let cwe = f.cwe.as_deref().unwrap_or("");
        let _ =
            writeln!(o, "{} {}  {}", style.severity(f.severity), style.bold(&safe(&f.title)), style.dim(cwe));
        let _ = writeln!(
            o,
            "         {}:{}  {}",
            safe(&f.path),
            f.line,
            style.dim(&format!("{}, {} confidence", f.rule, f.confidence.label()))
        );
        let _ = writeln!(o, "         {} {}", style.dim(">"), clip(&safe(&f.snippet), 110));
        let _ = writeln!(o, "         {} {}\n", style.dim("fix:"), safe(&f.fix));
    }

    let count = |s: Severity| a.findings.iter().filter(|f| f.severity == s).count();
    let _ = writeln!(
        o,
        "{} in {} files: {} critical, {} high, {} medium, {} low",
        style.bold(&format!("{} finding{}", a.findings.len(), plural(a.findings.len()))),
        a.files_scanned,
        count(Severity::Critical),
        count(Severity::High),
        count(Severity::Medium),
        count(Severity::Low)
    );
    if a.dependencies > 0 {
        let _ = writeln!(
            o,
            "{}",
            if a.dependencies_checked {
                format!("{} dependencies checked against osv.dev", a.dependencies)
            } else {
                format!(
                    "{} dependencies found but not checked; add --online to look up known CVEs",
                    a.dependencies
                )
            }
        );
    }
    if a.test_files_skipped > 0 {
        let _ = writeln!(o, "{} test files skipped; add --include-tests to scan them", a.test_files_skipped);
    }
    if a.large_files_skipped > 0 {
        let _ = writeln!(o, "{} large or minified source files skipped", a.large_files_skipped);
    }
    for w in &a.warnings {
        let _ = writeln!(o, "{} {}", style.paint("33", "warning:"), safe(w));
    }
    o
}

fn plural(n: usize) -> &'static str {
    if n == 1 {
        ""
    } else {
        "s"
    }
}

fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        s.chars().take(max - 1).chain(['…']).collect()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn control_characters_cannot_reach_the_terminal() {
        assert_eq!(super::safe("a\x1b[2Jb\r"), "a\u{fffd}[2Jb\u{fffd}");
    }
}
