//! binspect — terminal-based binary analysis & inspection tool.

mod app;
mod binary;
mod ui;

use std::io::{self, Stdout};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use clap::Parser;
use crossterm::{
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};

use crate::app::App;
use crate::binary::LoadedBinary;

/// Terminal-based binary analysis & inspection tool (ELF/PE).
///
/// Accepts several files, or directories (scanned one level deep); switch
/// between them with the Left/Right arrow keys.
#[derive(Parser, Debug)]
#[command(name = "binspect", version, about)]
struct Args {
    /// Binary files or directories to inspect
    #[arg(required = true, num_args = 1..)]
    files: Vec<PathBuf>,
}

fn main() -> Result<()> {
    let args = Args::parse();
    let paths = expand_paths(&args.files)?;

    // Load everything before touching the terminal, so I/O errors print as
    // normal messages instead of corrupting the TUI. Parse failures are NOT
    // fatal — those files open with raw-bytes panels still working.
    let mut binaries = Vec::new();
    for path in &paths {
        binaries.push(LoadedBinary::load(path)?);
    }

    // If the app panics while the terminal is in raw mode / alternate screen,
    // the user's shell would be left in a broken state. The panic hook makes
    // sure we always restore the terminal first.
    install_panic_hook();

    let mut terminal = init_terminal().context("failed to initialize terminal")?;
    let mut app = App::new(binaries);
    let result = app.run(&mut terminal);

    restore_terminal().context("failed to restore terminal")?;
    result
}

/// Turn the command-line arguments into a concrete file list: named files are
/// taken as-is, directories are expanded one level deep (no recursion — that
/// would pull in far more than intended from a path like `.`).
fn expand_paths(args: &[PathBuf]) -> Result<Vec<PathBuf>> {
    let mut out = Vec::new();

    for arg in args {
        if arg.is_dir() {
            let mut entries: Vec<PathBuf> = std::fs::read_dir(arg)
                .with_context(|| format!("cannot read directory {}", arg.display()))?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| p.is_file() && !is_skippable(p))
                .collect();
            // read_dir order is filesystem-dependent; sort for a stable UI.
            entries.sort();
            out.extend(entries);
        } else if arg.is_file() {
            out.push(arg.clone());
        } else {
            anyhow::bail!("not a file or directory: {}", arg.display());
        }
    }

    if out.is_empty() {
        anyhow::bail!("no files to inspect");
    }
    Ok(out)
}

/// Files that are never worth opening when expanding a directory.
fn is_skippable(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some("rs" | "toml" | "lock" | "md" | "txt" | "json" | "d")
    )
}

fn init_terminal() -> Result<Terminal<CrosstermBackend<Stdout>>> {
    enable_raw_mode()?;
    execute!(io::stdout(), EnterAlternateScreen)?;
    Ok(Terminal::new(CrosstermBackend::new(io::stdout()))?)
}

fn restore_terminal() -> Result<()> {
    disable_raw_mode()?;
    execute!(io::stdout(), LeaveAlternateScreen)?;
    Ok(())
}

fn install_panic_hook() {
    let original = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = restore_terminal();
        original(info);
    }));
}
