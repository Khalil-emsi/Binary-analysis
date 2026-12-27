//! Hostile input must never crash the tool. Malware is often malformed on
//! purpose, and a scanner meets every kind of broken source file.

use binspect::app::{App, Tab};
use binspect::audit;
use binspect::binary::LoadedBinary;
use binspect::{render, triage, ui};
use ratatui::{backend::TestBackend, Terminal};

/// Small deterministic generator, so a failure can be reproduced.
struct Random(u64);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % limit as u64) as usize
    }
}

fn damage(original: &[u8], random: &mut Random) -> Vec<u8> {
    let mut data = original.to_vec();
    if random.below(3) == 0 {
        data.truncate(1 + random.below(data.len()));
    }
    for _ in 0..1 + random.below(20) {
        // Half of the damage goes to the headers, where parsers are fragile.
        let range = if random.below(2) == 0 { data.len().min(1024) } else { data.len() };
        let at = random.below(range);
        data[at] = random.below(256) as u8;
    }
    data
}

#[test]
fn damaged_binaries_do_not_crash() {
    let original = std::fs::read("testbed/bin/dropper").unwrap();
    let path = std::env::temp_dir().join(format!("binspect-damaged-{}", std::process::id()));
    let mut random = Random(0x5eed);
    for _ in 0..300 {
        std::fs::write(&path, damage(&original, &mut random)).unwrap();
        let report = triage::analyze(&LoadedBinary::load(&path).unwrap());
        render::report(&report, render::Style { color: true });
        serde_json::to_string(&report).unwrap();
        triage::export::yara(&report, &triage::export::rule_strings(&report));
        triage::export::sigma(&report);
    }
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn damaged_source_does_not_crash() {
    let mut random = Random(0xc0de);
    for file in ["app.py", "server.js", "parser.c"] {
        let original = std::fs::read(format!("testbed/vulnapp/{file}")).unwrap();
        for _ in 0..100 {
            let mut data = damage(&original, &mut random);
            // Multi-byte characters in odd places catch bad slicing.
            let at = random.below(data.len());
            data.splice(at..at, "é漢🙂".bytes());
            let text = String::from_utf8_lossy(&data).into_owned();
            for ext in ["py", "js", "php", "java", "c", "go"] {
                audit::scan_text(&format!("x.{ext}"), text.clone());
            }
        }
    }
}

#[test]
fn every_panel_renders_at_any_size() {
    for name in ["testbed/bin/dropper", "testbed/bin/control", "test.txt"] {
        let binary = LoadedBinary::load(name.as_ref()).unwrap();
        let mut app = App::new(vec![binary]);
        for (width, height) in [(120, 40), (20, 5), (1, 1)] {
            let mut terminal = Terminal::new(TestBackend::new(width, height)).unwrap();
            for tab in Tab::ALL {
                app.file_mut().tab = tab;
                terminal.draw(|f| ui::render(f, &mut app)).unwrap();
            }
        }
    }
}

#[test]
fn findings_panel_shows_the_hidden_url() {
    let mut app = App::new(vec![LoadedBinary::load("testbed/bin/dropper".as_ref()).unwrap()]);
    app.file_mut().tab = Tab::Findings;
    let mut terminal = Terminal::new(TestBackend::new(120, 40)).unwrap();
    terminal.draw(|f| ui::render(f, &mut app)).unwrap();
    let screen: String = terminal.backend().buffer().content().iter().map(|c| c.symbol()).collect();
    for expected in ["8 Findings", "priority high", "T1027.013", "xor 0x2a: http://198.51.100.24/stage2.bin"]
    {
        assert!(screen.contains(expected), "missing {expected}");
    }
}
