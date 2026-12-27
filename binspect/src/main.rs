//! Command-line entry point.

use std::io::{self, IsTerminal, Stdout, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use crossterm::{
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, Terminal};

use binspect::app::App;
use binspect::audit::{self, sarif};
use binspect::binary::LoadedBinary;
use binspect::render::{self, Style};
use binspect::severity::Severity;
use binspect::triage::{self, export, Report};

/// Triage suspicious binaries and audit source code.
///
/// Give it files or folders to open the interactive viewer, or use one of the
/// commands for output that scripts and SIEMs can read.
#[derive(Parser, Debug)]
#[command(name = "binspect", version, args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
struct Args {
    /// Binary files or folders to open in the interactive viewer
    #[arg(required = true, num_args = 1..)]
    files: Vec<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Report on suspicious binaries: findings, indicators, ATT&CK techniques
    Report {
        /// Files or folders (folders are read one level deep)
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
        /// Write JSON, YARA, Sigma and ATT&CK Navigator files to this folder
        #[arg(long, value_name = "DIR")]
        out: Option<PathBuf>,
        /// Known-good files: strings found in them are left out of YARA rules
        #[arg(long, value_name = "PATH", requires = "out")]
        clean: Vec<PathBuf>,
    },
    /// Scan source code for vulnerabilities, secrets and vulnerable packages
    Scan {
        /// Project folder or single source file
        #[arg(default_value = ".")]
        path: PathBuf,
        /// Check dependencies on osv.dev (sends package names and versions)
        #[arg(long)]
        online: bool,
        /// Also scan test files
        #[arg(long)]
        include_tests: bool,
        /// Print JSON instead of text
        #[arg(long)]
        json: bool,
        /// Write a SARIF file for GitHub code scanning
        #[arg(long, value_name = "FILE")]
        sarif: Option<PathBuf>,
        /// Exit with code 1 if anything this severe is found
        #[arg(long, value_name = "SEVERITY")]
        fail_on: Option<Severity>,
    },
}

fn main() -> ExitCode {
    let result = match Args::parse() {
        Args { command: Some(Command::Report { files, json, out, clean }), .. } => {
            run_report(&files, json, out.as_deref(), &clean)
        }
        Args { command: Some(Command::Scan { path, online, include_tests, json, sarif, fail_on }), .. } => {
            let options = audit::Options { online, include_tests };
            run_scan(&path, options, json, sarif.as_deref(), fail_on)
        }
        Args { files, command: None } => run_viewer(&files).map(|()| ExitCode::SUCCESS),
    };
    result.unwrap_or_else(|e| {
        eprintln!("error: {e:#}");
        // 1 means "findings"; keep failures distinguishable in CI.
        ExitCode::from(2)
    })
}

fn style() -> Style {
    let wanted = io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    Style { color: wanted }
}

/// Print, treating a closed pipe (`binspect ... | head`) as success.
fn print(text: &str) -> Result<()> {
    match io::stdout().write_all(text.as_bytes()) {
        Err(e) if e.kind() == io::ErrorKind::BrokenPipe => Ok(()),
        other => other.context("cannot write output"),
    }
}

fn run_report(files: &[PathBuf], json: bool, out: Option<&Path>, clean: &[PathBuf]) -> Result<ExitCode> {
    let paths = expand_paths(files)?;
    let several = paths.len() > 1;
    let mut reports: Vec<Report> = Vec::new();
    for path in &paths {
        match LoadedBinary::load(path) {
            Ok(binary) => reports.push(triage::analyze(&binary)),
            // One locked or empty file must not stop a folder of samples.
            Err(e) if several => eprintln!("warning: skipped, {e:#}"),
            Err(e) => return Err(e),
        }
    }
    reports.sort_by_key(|r| std::cmp::Reverse(r.score));

    if json {
        print(&(serde_json::to_string_pretty(&reports)? + "\n"))?;
    } else {
        if several {
            print(&(render::summary(&reports, style()) + "\n"))?;
        }
        // In a folder, details of files with nothing to report are noise.
        for r in reports.iter().filter(|r| !several || !r.findings.is_empty()) {
            print(&(render::report(r, style()) + "\n"))?;
        }
    }
    if let Some(dir) = out {
        write_exports(&reports, dir, clean)?;
    }
    Ok(ExitCode::SUCCESS)
}

fn write_exports(reports: &[Report], dir: &Path, clean: &[PathBuf]) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let clean_files = if clean.is_empty() { Vec::new() } else { expand_paths(clean)? };
    let save = |name: String, content: String| -> Result<()> {
        let path = dir.join(name);
        std::fs::write(&path, content).with_context(|| format!("cannot write {}", path.display()))?;
        eprintln!("wrote {}", path.display());
        Ok(())
    };

    for r in reports {
        // The hash keeps same-named samples from overwriting each other.
        let stem = format!("{}-{}", export::base_name(&r.file), &r.hashes.sha256[..8]);
        save(format!("{stem}.json"), serde_json::to_string_pretty(r)?)?;

        let mut strings = export::rule_strings(r);
        let removed = export::remove_known_clean(
            &mut strings,
            clean_files.iter().filter_map(|p| std::fs::read(p).ok()),
        );
        for s in &removed {
            eprintln!("  {stem}: left out {s:?}, it also occurs in a clean file");
        }
        match export::yara(r, &strings) {
            Some(rule) => save(format!("{stem}.yar"), rule)?,
            None => eprintln!("  {stem}: no YARA rule, nothing distinctive enough"),
        }
        if let Some(rules) = export::sigma(r) {
            save(format!("{stem}.sigma.yml"), rules)?;
        }
    }
    save("attack-layer.json".into(), serde_json::to_string_pretty(&export::navigator(reports))?)
}

fn run_scan(
    path: &Path,
    options: audit::Options,
    json: bool,
    sarif_path: Option<&Path>,
    fail_on: Option<Severity>,
) -> Result<ExitCode> {
    let result = audit::scan(path, options)?;
    if json {
        print(&(serde_json::to_string_pretty(&result)? + "\n"))?;
    } else {
        print(&render::audit(&result, style()))?;
    }
    if let Some(file) = sarif_path {
        std::fs::write(file, serde_json::to_string_pretty(&sarif::build(&result))?)
            .with_context(|| format!("cannot write {}", file.display()))?;
    }
    // A CI job that asked for the CVE lookup must not pass because it failed.
    if options.online && result.dependencies > 0 && !result.dependencies_checked {
        anyhow::bail!("dependency check failed, see the warning above");
    }
    let failed = fail_on.is_some_and(|limit| result.findings.iter().any(|f| f.severity >= limit));
    Ok(if failed { ExitCode::from(1) } else { ExitCode::SUCCESS })
}

fn run_viewer(files: &[PathBuf]) -> Result<()> {
    let paths = expand_paths(files)?;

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
