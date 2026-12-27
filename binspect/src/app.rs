//! Application state and main event loop.
//!
//! State is two-level: [`App`] owns a list of [`FileView`]s (one per file on
//! the command line) and each `FileView` owns its own binary, panel
//! selection, scroll offsets and lazily-computed analysis caches. That way
//! switching files and coming back leaves you exactly where you were.

use std::time::Duration;

use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::{backend::Backend, Terminal};

use crate::binary::disasm::{self, Disassembly};
use crate::binary::refs::{self, Reference};
use crate::binary::strings::{self, ScanResult};
use crate::binary::LoadedBinary;
use crate::triage::{self, Report};
use crate::ui;

/// How long to block waiting for input before redrawing.
/// Keeps the UI responsive without spinning the CPU.
const TICK_RATE: Duration = Duration::from_millis(100);

/// The panels of the application, in tab-bar order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Hex,
    Strings,
    Refs,
    Sections,
    Symbols,
    Disasm,
    Imports,
    Findings,
}

impl Tab {
    pub const ALL: [Tab; 8] = [
        Tab::Hex,
        Tab::Strings,
        Tab::Refs,
        Tab::Sections,
        Tab::Symbols,
        Tab::Disasm,
        Tab::Imports,
        Tab::Findings,
    ];

    pub fn title(self) -> &'static str {
        match self {
            Tab::Hex => " 1 Hex ",
            Tab::Strings => " 2 Strings ",
            Tab::Refs => " 3 Refs ",
            Tab::Sections => " 4 Sections ",
            Tab::Symbols => " 5 Symbols ",
            Tab::Disasm => " 6 Disasm ",
            Tab::Imports => " 7 Imports ",
            Tab::Findings => " 8 Findings ",
        }
    }

    pub fn index(self) -> usize {
        Self::ALL.iter().position(|t| *t == self).unwrap()
    }

    pub fn next(self) -> Tab {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Tab {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }

    /// Map keys '1'..'8' to a tab.
    pub fn from_digit(c: char) -> Option<Tab> {
        let idx = (c.to_digit(10)? as usize).checked_sub(1)?;
        Self::ALL.get(idx).copied()
    }
}

/// Everything tied to one open file.
pub struct FileView {
    pub binary: LoadedBinary,
    pub tab: Tab,
    /// Scroll offset per tab, so switching panels doesn't lose your place.
    pub scroll: [usize; Tab::ALL.len()],
    /// Lazily computed analyses — each runs once, on first visit to its tab.
    strings: Option<ScanResult>,
    references: Option<Vec<Reference>>,
    disasm: Option<Result<Disassembly, String>>,
    report: Option<Report>,
    /// Selected line in the disasm view (cursor, not scroll).
    pub disasm_cursor: usize,
    /// Cursor positions to return to after following jumps (Backspace).
    disasm_history: Vec<usize>,
}

impl FileView {
    pub fn new(binary: LoadedBinary) -> Self {
        Self {
            binary,
            tab: Tab::Hex,
            scroll: [0; Tab::ALL.len()],
            strings: None,
            references: None,
            disasm: None,
            report: None,
            disasm_cursor: 0,
            disasm_history: Vec::new(),
        }
    }

    /// String scan results, computed on first access.
    pub fn strings(&mut self) -> &ScanResult {
        if self.strings.is_none() {
            let include_utf16 = self.binary.is_pe();
            self.strings = Some(strings::scan(self.binary.data(), include_utf16));
        }
        self.strings.as_ref().unwrap()
    }

    /// External references, derived from the string scan.
    pub fn references(&mut self) -> &[Reference] {
        if self.references.is_none() {
            // Force the string scan first, then classify what it found.
            let found = refs::extract(&self.strings().strings);
            self.references = Some(found);
        }
        self.references.as_deref().unwrap_or_default()
    }

    /// Triage report, computed on first access.
    pub fn report(&mut self) -> &Report {
        if self.report.is_none() {
            self.strings();
            let strings = self.strings.as_ref().map_or(&[][..], |s| &s.strings);
            self.report = Some(triage::analyze_with(&self.binary, strings));
        }
        self.report.as_ref().unwrap()
    }

    /// Disassembly, computed on first access.
    pub fn disasm(&mut self) -> &Result<Disassembly, String> {
        if self.disasm.is_none() {
            let result = match &self.binary.info {
                Ok(info) => disasm::disassemble(self.binary.data(), info),
                Err(e) => Err(format!("file did not parse: {e}")),
            };
            self.disasm = Some(result);
        }
        self.disasm.as_ref().unwrap()
    }

    /// Clamp the current tab's scroll to `max` (content length minus
    /// viewport height, known only at render time) and return it.
    pub fn clamp_scroll(&mut self, max: usize) -> usize {
        let s = &mut self.scroll[self.tab.index()];
        *s = (*s).min(max);
        *s
    }

    fn scroll_by(&mut self, delta: isize) {
        let s = &mut self.scroll[self.tab.index()];
        *s = s.saturating_add_signed(delta);
    }

    fn move_cursor(&mut self, delta: isize) {
        self.disasm_cursor = self.disasm_cursor.saturating_add_signed(delta);
    }

    /// Enter on a direct branch/call: jump the cursor to its target if the
    /// target lies inside the disassembled section.
    fn follow_jump(&mut self) {
        let Some(Ok(d)) = &self.disasm else { return };
        let Some(line) = d.lines.get(self.disasm_cursor) else {
            return;
        };
        let Some(target) = line.target else { return };
        if let Some(idx) = d.index_of(target) {
            self.disasm_history.push(self.disasm_cursor);
            self.disasm_cursor = idx;
        }
    }
}

pub struct App {
    /// One entry per file given on the command line; never empty.
    pub files: Vec<FileView>,
    /// Index into `files` of the file being inspected.
    pub current: usize,
    pub show_help: bool,
    should_quit: bool,
}

impl App {
    pub fn new(binaries: Vec<LoadedBinary>) -> Self {
        debug_assert!(!binaries.is_empty(), "App requires at least one file");
        Self {
            files: binaries.into_iter().map(FileView::new).collect(),
            current: 0,
            show_help: false,
            should_quit: false,
        }
    }

    pub fn file(&self) -> &FileView {
        &self.files[self.current]
    }

    pub fn file_mut(&mut self) -> &mut FileView {
        &mut self.files[self.current]
    }

    /// Main loop: draw, then handle input, until quit.
    pub fn run<B: Backend>(&mut self, terminal: &mut Terminal<B>) -> Result<()> {
        while !self.should_quit {
            terminal.draw(|frame| ui::render(frame, self))?;
            self.handle_events()?;
        }
        Ok(())
    }

    fn handle_events(&mut self) -> Result<()> {
        if event::poll(TICK_RATE)? {
            if let Event::Key(key) = event::read()? {
                // Windows terminals emit both Press and Release events;
                // only react to Press so keys don't fire twice.
                if key.kind == KeyEventKind::Press {
                    self.handle_key(key);
                }
            }
        }
        Ok(())
    }

    fn handle_key(&mut self, key: KeyEvent) {
        // While the help overlay is open it swallows all input.
        if self.show_help {
            if matches!(
                key.code,
                KeyCode::Char('?') | KeyCode::Char('q') | KeyCode::Esc
            ) {
                self.show_help = false;
            }
            return;
        }

        // App-level keys: quitting, help, and switching between files.
        match key.code {
            KeyCode::Char('q') => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => {
                self.should_quit = true;
                return;
            }
            KeyCode::Char('?') => {
                self.show_help = true;
                return;
            }
            KeyCode::Right | KeyCode::Char(']') => return self.next_file(),
            KeyCode::Left | KeyCode::Char('[') => return self.prev_file(),
            _ => {}
        }

        let file = self.file_mut();

        // The disasm view navigates by cursor rather than raw scroll, so it
        // handles movement itself; other keys fall through.
        if file.tab == Tab::Disasm {
            match key.code {
                KeyCode::Enter => return file.follow_jump(),
                KeyCode::Backspace => {
                    if let Some(prev) = file.disasm_history.pop() {
                        file.disasm_cursor = prev;
                    }
                    return;
                }
                KeyCode::Char('j') | KeyCode::Down => return file.move_cursor(1),
                KeyCode::Char('k') | KeyCode::Up => return file.move_cursor(-1),
                KeyCode::PageDown | KeyCode::Char('f') => return file.move_cursor(25),
                KeyCode::PageUp | KeyCode::Char('b') => return file.move_cursor(-25),
                KeyCode::Char('g') | KeyCode::Home => {
                    file.disasm_cursor = 0;
                    return;
                }
                // Clamped to the line count at render time.
                KeyCode::Char('G') | KeyCode::End => {
                    file.disasm_cursor = usize::MAX;
                    return;
                }
                _ => {}
            }
        }

        match key.code {
            // Panel switching
            KeyCode::Tab => file.tab = file.tab.next(),
            KeyCode::BackTab => file.tab = file.tab.prev(),
            KeyCode::Char(c @ '1'..='8') => {
                if let Some(tab) = Tab::from_digit(c) {
                    file.tab = tab;
                }
            }

            // Scrolling (clamped to content length at render time)
            KeyCode::Char('j') | KeyCode::Down => file.scroll_by(1),
            KeyCode::Char('k') | KeyCode::Up => file.scroll_by(-1),
            KeyCode::PageDown | KeyCode::Char('f') => file.scroll_by(25),
            KeyCode::PageUp | KeyCode::Char('b') => file.scroll_by(-25),
            KeyCode::Char('g') | KeyCode::Home => file.scroll[file.tab.index()] = 0,
            // Jump to bottom: set to MAX and let the panel clamp it.
            KeyCode::Char('G') | KeyCode::End => file.scroll[file.tab.index()] = usize::MAX,

            _ => {}
        }
    }

    fn next_file(&mut self) {
        self.current = (self.current + 1) % self.files.len();
    }

    fn prev_file(&mut self) {
        self.current = (self.current + self.files.len() - 1) % self.files.len();
    }
}
