//! All ratatui rendering. One render_* function per UI region/panel.
//!
//! Layout, top to bottom: file bar (only with more than one file open),
//! panel tab bar, content area, status bar.

use ratatui::{
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span},
    widgets::{Block, Borders, Clear, Paragraph, Tabs},
    Frame,
};

use crate::app::{App, FileView, Tab};
use crate::binary::hardening::State;
use crate::binary::refs::{RefKind, Reference};
use crate::binary::{arch_name, format_name, human_size};
use crate::severity::Severity;
use crate::triage::{Priority, Report};

const BG_STATUS: Color = Color::Rgb(30, 30, 40);
const ACCENT: Color = Color::Cyan;
const CURSOR_BG: Color = Color::Rgb(45, 45, 65);

pub fn render(frame: &mut Frame, app: &mut App) {
    let show_file_bar = app.files.len() > 1;

    let constraints: Vec<Constraint> = if show_file_bar {
        vec![
            Constraint::Length(1), // file bar
            Constraint::Length(1), // panel tabs
            Constraint::Min(0),    // content
            Constraint::Length(1), // status
        ]
    } else {
        vec![
            Constraint::Length(1),
            Constraint::Min(0),
            Constraint::Length(1),
        ]
    };
    let areas = Layout::vertical(constraints).split(frame.area());

    let (tabs_area, content_area, status_area) = if show_file_bar {
        render_file_bar(frame, app, areas[0]);
        (areas[1], areas[2], areas[3])
    } else {
        (areas[0], areas[1], areas[2])
    };

    render_tab_bar(frame, app.file(), tabs_area);
    render_status_bar(frame, app.file(), status_area);
    render_content(frame, app.file_mut(), content_area);

    if app.show_help {
        render_help_overlay(frame);
    }
}

fn render_file_bar(frame: &mut Frame, app: &App, area: Rect) {
    let titles = app
        .files
        .iter()
        .enumerate()
        .map(|(i, f)| Line::from(format!(" {}:{} ", i + 1, f.binary.file_name())));

    let bar = Tabs::new(titles)
        .select(app.current)
        .style(Style::new().fg(Color::DarkGray).bg(BG_STATUS))
        .highlight_style(Style::new().fg(Color::Black).bg(Color::Magenta).bold())
        .divider(Span::styled("│", Style::new().fg(Color::DarkGray)));
    frame.render_widget(bar, area);
}

fn render_tab_bar(frame: &mut Frame, file: &FileView, area: Rect) {
    let titles = Tab::ALL.iter().map(|t| Line::from(t.title()));
    let tabs = Tabs::new(titles)
        .select(file.tab.index())
        .style(Style::new().fg(Color::DarkGray))
        .highlight_style(Style::new().fg(Color::Black).bg(ACCENT).bold())
        .divider(Span::styled("│", Style::new().fg(Color::DarkGray)));
    frame.render_widget(tabs, area);
}

fn render_content(frame: &mut Frame, file: &mut FileView, area: Rect) {
    match file.tab {
        Tab::Hex => render_hex(frame, file, area),
        Tab::Strings => render_strings(frame, file, area),
        Tab::Refs => render_refs(frame, file, area),
        Tab::Sections => render_sections(frame, file, area),
        Tab::Symbols => render_symbols(frame, file, area),
        Tab::Disasm => render_disasm(frame, file, area),
        Tab::Imports => render_imports(frame, file, area),
        Tab::Findings => render_findings(frame, file, area),
    }
}

// ---------------------------------------------------------------- hex view

const BYTES_PER_ROW: usize = 16;

fn render_hex(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let block = panel_block("Hex");
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    let total_rows = file.binary.data().len().div_ceil(BYTES_PER_ROW);
    let visible = inner.height as usize;
    let scroll = file.clamp_scroll(total_rows.saturating_sub(visible));

    let data = file.binary.data();
    let end_row = (scroll + visible).min(total_rows);
    let lines: Vec<Line> = (scroll..end_row)
        .map(|row| {
            let start = row * BYTES_PER_ROW;
            let end = (start + BYTES_PER_ROW).min(data.len());
            hex_line(start, &data[start..end])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

/// One hex row: `00001280  4d 5a 90 00 ...  |MZ..............|`
fn hex_line(offset: usize, chunk: &[u8]) -> Line<'static> {
    let dim = Style::new().fg(Color::DarkGray);
    let mut spans = Vec::with_capacity(BYTES_PER_ROW + 4);

    spans.push(Span::styled(format!("{offset:08x}  "), Style::new().fg(ACCENT)));

    // Hex column: dim zero bytes so real data pops out; extra gap after
    // 8 bytes, classic hexdump style.
    for i in 0..BYTES_PER_ROW {
        match chunk.get(i) {
            Some(0) => spans.push(Span::styled("00 ", dim)),
            Some(b) => spans.push(Span::raw(format!("{b:02x} "))),
            None => spans.push(Span::raw("   ")), // pad short final row
        }
        if i == 7 {
            spans.push(Span::raw(" "));
        }
    }

    spans.push(Span::styled(" |", dim));
    for &b in chunk {
        if (0x20..=0x7e).contains(&b) {
            spans.push(Span::styled(
                (b as char).to_string(),
                Style::new().fg(Color::Green),
            ));
        } else {
            spans.push(Span::styled(".", dim));
        }
    }
    spans.push(Span::styled("|", dim));

    Line::from(spans)
}

// ------------------------------------------------------------ strings view

fn render_strings(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let (total, truncated) = {
        let r = file.strings();
        (r.strings.len(), r.truncated)
    };
    let block = panel_block(&format!(
        "Strings ({total}{})",
        if truncated { ", truncated" } else { "" }
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    if total == 0 {
        return render_empty(frame, inner, "no printable strings found");
    }

    let visible = inner.height as usize;
    let scroll = file.clamp_scroll(total.saturating_sub(visible));
    let dim = Style::new().fg(Color::DarkGray);

    let lines: Vec<Line> = file.strings().strings[scroll..(scroll + visible).min(total)]
        .iter()
        .map(|s| {
            Line::from(vec![
                Span::styled(format!("{:08x}  ", s.offset), Style::new().fg(ACCENT)),
                Span::styled(format!("{:<6}", s.encoding.tag()), dim),
                Span::styled(s.text.clone(), Style::new().fg(Color::Green)),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

// --------------------------------------------------------- references view

fn render_refs(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let total = file.references().len();
    let notable = file.references().iter().filter(|r| r.notable.is_some()).count();

    let block = panel_block(&format!(
        "References ({total}{})",
        if notable > 0 {
            format!(", {notable} notable")
        } else {
            String::new()
        }
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    if total == 0 {
        return render_empty(
            frame,
            inner,
            "no paths, URLs or registry keys found (possibly packed)",
        );
    }

    let visible = inner.height as usize;
    let scroll = file.clamp_scroll(total.saturating_sub(visible));

    let lines: Vec<Line> = file.references()[scroll..(scroll + visible).min(total)]
        .iter()
        .map(ref_line)
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

fn ref_line(r: &Reference) -> Line<'static> {
    let dim = Style::new().fg(Color::DarkGray);

    // Colour by kind: network-facing things are the ones you look at first.
    let text_color = match r.kind {
        RefKind::Url | RefKind::Ipv4 => Color::Red,
        RefKind::RegistryKey => Color::Magenta,
        RefKind::WindowsPath | RefKind::UnixPath => Color::Green,
        RefKind::Library => Color::Blue,
    };

    let mut spans = vec![
        Span::styled(format!("{:08x}  ", r.offset), Style::new().fg(ACCENT)),
        Span::styled(format!("{:<9}", r.kind.label()), dim),
        Span::styled(r.text.clone(), Style::new().fg(text_color)),
    ];
    if r.count > 1 {
        spans.push(Span::styled(format!("  x{}", r.count), dim));
    }
    if let Some(note) = r.notable {
        spans.push(Span::styled(
            format!("   ← {note}"),
            Style::new().fg(Color::Yellow),
        ));
    }
    Line::from(spans)
}

// ------------------------------------------------- sections & symbols views

/// Shared scaffolding for the table panels: draws the block + header line,
/// clamps scroll, returns (rows area, scroll, end index). None means there
/// was nothing to draw and a message has already been shown.
#[allow(clippy::too_many_arguments)]
fn table_setup(
    frame: &mut Frame,
    file: &mut FileView,
    area: Rect,
    title: &str,
    total: usize,
    error: Option<String>,
    header: Line<'static>,
    empty_hint: &str,
) -> Option<(Rect, usize, usize)> {
    let block = panel_block(title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height < 2 {
        return None;
    }

    let msg = match error {
        Some(e) => Some(format!("unavailable — file did not parse ({e})")),
        None if total == 0 => Some(empty_hint.to_string()),
        None => None,
    };
    if let Some(msg) = msg {
        render_empty(frame, inner, &msg);
        return None;
    }

    let [header_area, rows_area] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(0)]).areas(inner);
    frame.render_widget(
        Paragraph::new(header).style(Style::new().fg(Color::DarkGray).bold()),
        header_area,
    );

    let visible = rows_area.height as usize;
    let scroll = file.clamp_scroll(total.saturating_sub(visible));
    let end = (scroll + visible).min(total);
    Some((rows_area, scroll, end))
}

fn render_sections(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let (total, error) = match &file.binary.info {
        Ok(info) => (info.sections.len(), None),
        Err(e) => (0, Some(e.clone())),
    };

    let header = Line::from(format!(
        " {:<20} {:>16} {:>10}  {:<5} {}",
        "NAME", "VADDR", "SIZE", "PERMS", "KIND"
    ));
    let Some((rows_area, scroll, end)) = table_setup(
        frame,
        file,
        area,
        &format!("Sections ({total})"),
        total,
        error,
        header,
        "no sections (raw binary or corrupt headers)",
    ) else {
        return;
    };

    let Ok(info) = &file.binary.info else { return };
    let dim = Style::new().fg(Color::DarkGray);

    let lines: Vec<Line> = info.sections[scroll..end]
        .iter()
        .map(|s| {
            // Executable sections are where code lives — make them obvious.
            let name_style = if s.execute {
                Style::new().fg(Color::Yellow).bold()
            } else {
                Style::new()
            };
            let mut spans = vec![
                Span::styled(format!(" {:<20}", truncate(&s.name, 20)), name_style),
                Span::styled(
                    format!(" {:>16}", format!("0x{:x}", s.addr)),
                    Style::new().fg(ACCENT),
                ),
                Span::raw(format!(" {:>10}", s.size)),
                Span::raw("  "),
            ];
            spans.extend(perm_spans(s.read, s.write, s.execute));
            spans.push(Span::styled(format!("  {}", s.kind), dim));
            Line::from(spans)
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), rows_area);
}

fn render_symbols(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let (total, error) = match &file.binary.info {
        Ok(info) => (info.symbols.len(), None),
        Err(e) => (0, Some(e.clone())),
    };

    let header = Line::from(format!(
        " {:>16} {:>8}  {:<8} {:<4} {}",
        "ADDRESS", "SIZE", "KIND", "TBL", "NAME"
    ));
    // PE binaries normally carry no symbol table (names live in .pdb files),
    // so an empty panel here is expected rather than a failure — say so.
    let hint = if file.binary.is_pe() {
        "no symbol table — normal for PE binaries (symbols live in .pdb); see the Imports panel"
    } else {
        "no symbols found (binary is stripped)"
    };
    let Some((rows_area, scroll, end)) = table_setup(
        frame,
        file,
        area,
        &format!("Symbols ({total})"),
        total,
        error,
        header,
        hint,
    ) else {
        return;
    };

    let Ok(info) = &file.binary.info else { return };
    let dim = Style::new().fg(Color::DarkGray);

    let lines: Vec<Line> = info.symbols[scroll..end]
        .iter()
        .map(|s| {
            let kind_style = match s.kind {
                "func" => Style::new().fg(Color::Yellow),
                "object" => Style::new().fg(Color::Green),
                _ => dim,
            };
            Line::from(vec![
                Span::styled(
                    format!(" {:>16}", format!("0x{:x}", s.addr)),
                    Style::new().fg(ACCENT),
                ),
                Span::raw(format!(" {:>8}", s.size)),
                Span::styled(format!("  {:<8}", s.kind), kind_style),
                Span::styled(format!(" {:<4}", if s.dynamic { "dyn" } else { "sym" }), dim),
                Span::raw(format!(" {}", s.name)),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), rows_area);
}

// ------------------------------------------------------------- disasm view

/// Widest the raw-bytes column gets before truncating (x86 instructions run
/// up to 15 bytes; beyond 8 they're rare and eat horizontal space).
const DISASM_BYTES_COL: usize = 8 * 3;

fn render_disasm(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let (total, section, truncated) = match file.disasm() {
        Ok(d) => (d.lines.len(), d.section.clone(), d.truncated),
        Err(e) => {
            let e = e.clone();
            let block = panel_block("Disassembly");
            let inner = block.inner(area);
            frame.render_widget(block, area);
            render_empty(frame, inner, &e);
            return;
        }
    };

    let block = panel_block(&format!(
        "Disassembly — {section} ({total} instructions{}) — Enter: follow · Backspace: back",
        if truncated { ", truncated" } else { "" }
    ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 || total == 0 {
        return;
    }

    // Clamp the cursor, then move the viewport just enough to keep it in view.
    file.disasm_cursor = file.disasm_cursor.min(total - 1);
    let cursor = file.disasm_cursor;
    let visible = inner.height as usize;
    let slot = &mut file.scroll[Tab::Disasm.index()];
    if cursor < *slot {
        *slot = cursor;
    } else if cursor >= *slot + visible {
        *slot = cursor + 1 - visible;
    }
    *slot = (*slot).min(total.saturating_sub(visible));
    let scroll = *slot;

    let Ok(d) = file.disasm() else { return };
    let dim = Style::new().fg(Color::DarkGray);

    let lines: Vec<Line> = d.lines[scroll..(scroll + visible).min(total)]
        .iter()
        .enumerate()
        .map(|(i, l)| {
            // "»" flags a line some other instruction branches to.
            let marker = if l.is_target {
                Span::styled("»", Style::new().fg(ACCENT).bold())
            } else {
                Span::raw(" ")
            };

            let mut bytes = l.bytes.clone();
            if bytes.len() > DISASM_BYTES_COL {
                bytes.truncate(DISASM_BYTES_COL - 1);
                bytes.push('…');
            }

            // Followable branches in yellow; bad decodes (linear sweep
            // hitting embedded data) dim red; everything else default.
            let text_style = if l.text.starts_with("(bad)") {
                Style::new().fg(Color::Red).dim()
            } else if l.target.is_some() {
                Style::new().fg(Color::Yellow)
            } else {
                Style::new()
            };

            let line = Line::from(vec![
                marker,
                Span::styled(
                    format!("{:>12} ", format!("{:x}", l.addr)),
                    Style::new().fg(ACCENT),
                ),
                Span::styled(format!("{bytes:<width$}  ", width = DISASM_BYTES_COL), dim),
                Span::styled(l.text.clone(), text_style),
            ]);
            if scroll + i == cursor {
                line.style(Style::new().bg(CURSOR_BG))
            } else {
                line
            }
        })
        .collect();

    frame.render_widget(Paragraph::new(lines), inner);
}

// ------------------------------------------------------------ imports view

fn render_imports(frame: &mut Frame, file: &mut FileView, area: Rect) {
    // Build the flat display list first: library headers, their functions,
    // then exports. Flattening lets one scroll offset drive the whole view.
    let (lines, title) = imports_lines(file);

    let block = panel_block(&title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    let total = lines.len();
    let visible = inner.height as usize;
    let scroll = file.clamp_scroll(total.saturating_sub(visible));
    let slice = &lines[scroll.min(total)..(scroll + visible).min(total)];

    frame.render_widget(Paragraph::new(slice.to_vec()), inner);
}

fn imports_lines(file: &FileView) -> (Vec<Line<'static>>, String) {
    let dim = Style::new().fg(Color::DarkGray);
    let plain = |msg: String| (vec![Line::styled(msg, dim)], "Imports/Exports".to_string());

    let info = match &file.binary.info {
        Ok(info) => info,
        Err(e) => return plain(format!("unavailable — file did not parse ({e})")),
    };

    let table = match &info.imports {
        Ok(t) => t,
        Err(e) => return plain(format!("could not read import table: {e}")),
    };

    if table.libraries.is_empty() && table.exports.is_empty() {
        return plain(
            if info.has_import_section {
                "no imports or exports found (statically linked, or packed)"
            } else {
                "no import/export tables in this file"
            }
            .to_string(),
        );
    }

    let suspicious = table.suspicious_count();
    let title = format!(
        "Imports ({} from {} libs) · Exports ({}){}",
        table.total_imports(),
        table.libraries.len(),
        table.exports.len(),
        if suspicious > 0 {
            format!(" · {suspicious} flagged")
        } else {
            String::new()
        }
    );

    let mut lines: Vec<Line<'static>> = Vec::new();

    for lib in &table.libraries {
        let flagged = lib.functions.iter().filter(|f| f.suspicion.is_some()).count();
        let mut header = vec![
            Span::styled(lib.name.clone(), Style::new().fg(ACCENT).bold()),
            Span::styled(format!("  ({} functions)", lib.functions.len()), dim),
        ];
        if flagged > 0 {
            header.push(Span::styled(
                format!("  {flagged} flagged"),
                Style::new().fg(Color::Red),
            ));
        }
        lines.push(Line::from(header));

        for f in &lib.functions {
            match f.suspicion {
                Some(reason) => lines.push(Line::from(vec![
                    Span::styled("  ! ", Style::new().fg(Color::Red).bold()),
                    Span::styled(
                        format!("{:<32}", truncate(&f.name, 32)),
                        Style::new().fg(Color::Red),
                    ),
                    Span::styled(reason.to_string(), Style::new().fg(Color::Yellow)),
                ])),
                None => lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::raw(f.name.clone()),
                ])),
            }
        }
        lines.push(Line::raw(""));
    }

    if !table.exports.is_empty() {
        lines.push(Line::styled(
            "EXPORTS".to_string(),
            Style::new().fg(ACCENT).bold(),
        ));
        for e in &table.exports {
            lines.push(Line::from(vec![
                Span::styled(
                    format!("  {:>16}  ", format!("0x{:x}", e.addr)),
                    Style::new().fg(ACCENT),
                ),
                Span::raw(e.name.clone()),
            ]));
        }
    }

    (lines, title)
}

// ----------------------------------------------------------- findings view

fn render_findings(frame: &mut Frame, file: &mut FileView, area: Rect) {
    let report = file.report();
    let title = format!(
        "Findings ({}) · priority {} · score {}/100",
        report.findings.len(),
        report.priority.label(),
        report.score
    );
    let lines = findings_lines(report);

    let block = panel_block(&title);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    if inner.height == 0 {
        return;
    }

    let total = lines.len();
    let visible = inner.height as usize;
    let scroll = file.clamp_scroll(total.saturating_sub(visible));
    let slice = &lines[scroll.min(total)..(scroll + visible).min(total)];
    frame.render_widget(Paragraph::new(slice.to_vec()), inner);
}

fn findings_lines(report: &Report) -> Vec<Line<'static>> {
    let dim = Style::new().fg(Color::DarkGray);
    let heading = |t: &str| Line::styled(t.to_string(), Style::new().fg(ACCENT).bold());
    let mut lines = Vec::new();

    if report.priority == Priority::None {
        lines.push(Line::styled(
            "nothing suspicious found — that is not proof the file is safe",
            Style::new().fg(Color::Green),
        ));
        lines.push(Line::raw(""));
    }
    for f in &report.findings {
        let color = match f.severity {
            Severity::Critical | Severity::High => Color::Red,
            Severity::Medium => Color::Yellow,
            Severity::Low => Color::Blue,
        };
        lines.push(Line::from(vec![
            Span::styled(format!("{:<9}", f.severity.label()), Style::new().fg(color).bold()),
            Span::styled(f.title, Style::new().bold()),
            Span::styled(
                f.technique.map_or(String::new(), |t| format!("  {} {}", t.id, t.name)),
                Style::new().fg(Color::Magenta),
            ),
        ]));
        lines.push(Line::styled(format!("         {}", f.why), dim));
        for e in &f.evidence {
            let at = e.offset.map_or(String::new(), |o| format!("{o:08x}  "));
            lines.push(Line::from(vec![
                Span::raw("         "),
                Span::styled(at, Style::new().fg(ACCENT)),
                Span::raw(e.text.clone()),
            ]));
        }
        lines.push(Line::raw(""));
    }

    if !report.iocs.is_empty() {
        lines.push(heading("INDICATORS (defanged)"));
        for i in &report.iocs {
            let hidden = i.hidden.as_ref().map_or(String::new(), |h| format!("  ← hidden: {h}"));
            lines.push(Line::from(vec![
                Span::styled(format!("{:<9}", i.kind.label()), dim),
                Span::raw(i.defanged.clone()),
                Span::styled(hidden, Style::new().fg(Color::Yellow)),
            ]));
        }
        lines.push(Line::raw(""));
    }

    if !report.hardening.is_empty() {
        lines.push(heading("HARDENING"));
        for c in &report.hardening {
            let (word, color) = match c.state {
                State::Yes => ("yes", Color::Green),
                State::Partial => ("partial", Color::Yellow),
                State::No => ("no", Color::Red),
                State::Unknown => ("unknown", Color::DarkGray),
            };
            lines.push(Line::from(vec![
                Span::raw(format!("{:<14}", c.name)),
                Span::styled(format!("{word:<9}"), Style::new().fg(color)),
                Span::styled(c.note, dim),
            ]));
        }
        lines.push(Line::raw(""));
    }

    lines.push(heading("HASHES"));
    lines.push(Line::raw(format!("SHA-256  {}", report.hashes.sha256)));
    lines.push(Line::raw(format!("MD5      {}", report.hashes.md5)));
    if let Some(h) = &report.imphash {
        lines.push(Line::raw(format!("Imphash  {h}")));
    }
    lines
}

// ------------------------------------------------------- status bar & chrome

fn render_status_bar(frame: &mut Frame, file: &FileView, area: Rect) {
    let sep = Span::styled("  │  ", Style::new().fg(Color::DarkGray));

    let mut spans = vec![
        Span::raw(" "),
        Span::styled(file.binary.file_name(), Style::new().fg(ACCENT).bold()),
        sep.clone(),
        Span::raw(human_size(file.binary.size())),
        sep.clone(),
    ];

    match &file.binary.info {
        Ok(info) => {
            spans.push(Span::styled(
                format!("{} {}", format_name(info.format), arch_name(info.arch)),
                Style::new().fg(Color::Green),
            ));
            spans.push(sep.clone());
            spans.push(Span::raw("entry "));
            spans.push(Span::styled(
                format!("0x{:x}", info.entry),
                Style::new().fg(ACCENT),
            ));
        }
        Err(e) => {
            spans.push(Span::styled(
                format!("unrecognized format ({e})"),
                Style::new().fg(Color::Red),
            ));
        }
    }

    spans.push(sep);
    spans.push(Span::styled("? help", Style::new().fg(Color::DarkGray)));

    let bar = Paragraph::new(Line::from(spans)).style(Style::new().bg(BG_STATUS));
    frame.render_widget(bar, area);
}

fn render_empty(frame: &mut Frame, area: Rect, msg: &str) {
    let p = Paragraph::new(msg.to_string())
        .style(Style::new().fg(Color::DarkGray))
        .centered();
    frame.render_widget(p, area);
}

fn panel_block(title: &str) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_style(Style::new().fg(Color::DarkGray))
        .title(format!(" {title} "))
        .title_style(Style::new().fg(ACCENT).bold())
}

/// `r w x` with each granted permission coloured, dashes dimmed.
fn perm_spans(read: bool, write: bool, execute: bool) -> Vec<Span<'static>> {
    let dim = Style::new().fg(Color::DarkGray);
    let flag = |on: bool, c: char, color: Color| {
        if on {
            Span::styled(c.to_string(), Style::new().fg(color).bold())
        } else {
            Span::styled("-".to_string(), dim)
        }
    };
    vec![
        flag(read, 'r', Color::Green),
        flag(write, 'w', Color::Yellow),
        flag(execute, 'x', Color::Red),
    ]
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max.saturating_sub(1)).collect();
        format!("{cut}…")
    }
}

fn render_help_overlay(frame: &mut Frame) {
    let bindings: [(&str, &str); 11] = [
        ("q / Ctrl-c", "quit"),
        ("← / → or [ / ]", "previous / next file"),
        ("Tab / Shift-Tab", "next / previous panel"),
        ("1-8", "jump to panel"),
        ("j / k", "scroll down / up"),
        ("f / PgDn  b / PgUp", "page down / up"),
        ("g / Home  G / End", "jump to top / bottom"),
        ("Enter", "follow jump target (disasm)"),
        ("Backspace", "back after follow (disasm)"),
        ("?", "toggle this help"),
        ("Esc", "close overlay"),
    ];

    let area = centered_rect(frame.area(), 46, bindings.len() as u16 + 2);

    let lines: Vec<Line> = bindings
        .iter()
        .map(|(key, action)| {
            Line::from(vec![
                Span::styled(format!(" {key:<20}"), Style::new().fg(ACCENT)),
                Span::raw(*action),
            ])
        })
        .collect();

    let help = Paragraph::new(lines).block(
        Block::default()
            .borders(Borders::ALL)
            .border_style(Style::new().fg(ACCENT))
            .title(" Keybindings ")
            .title_style(Style::new().fg(ACCENT).bold()),
    );

    // Clear erases whatever panel content sits underneath the popup.
    frame.render_widget(Clear, area);
    frame.render_widget(help, area);
}

/// A `width` x `height` rect centred inside `outer`, clamped to fit.
fn centered_rect(outer: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(outer.width);
    let h = height.min(outer.height);
    Rect {
        x: outer.x + (outer.width - w) / 2,
        y: outer.y + (outer.height - h) / 2,
        width: w,
        height: h,
    }
}
