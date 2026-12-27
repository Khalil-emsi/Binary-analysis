//! File loading and format detection.
//!
//! The file is memory-mapped (never fully read into RAM) and parsed with the
//! `object` crate. Parsed metadata is copied into an owned [`BinaryInfo`] so
//! nothing borrows from the mmap — this avoids self-referential struct
//! problems and keeps the rest of the app simple.

use std::fs::File;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use memmap2::Mmap;

use super::hardening::{self, Check};
use super::pe::{self, ImportExportTable};
use object::{
    elf, pe as pe_flags, Architecture, BinaryFormat, Object, ObjectSection, ObjectSymbol,
    SectionFlags, SectionKind, SymbolKind,
};

/// Owned metadata about a successfully parsed binary.
///
/// Everything is copied out of the `object::File` at parse time so nothing
/// borrows from the mmap. Sections and symbols come from `object`'s unified
/// trait surface — the exact same code handles ELF and PE.
#[derive(Debug, Clone)]
pub struct BinaryInfo {
    pub format: BinaryFormat,
    pub arch: Architecture,
    /// Entry point virtual address.
    pub entry: u64,
    pub sections: Vec<SectionInfo>,
    /// Merged static (.symtab) + dynamic (.dynsym) symbols, sorted by address.
    pub symbols: Vec<SymbolInfo>,
    /// Imports/exports. Extracted here rather than lazily because the
    /// `object::File` borrows the mmap and doesn't outlive parsing.
    pub imports: Result<ImportExportTable, String>,
    /// Whether import data was expected to exist (affects the empty message).
    pub has_import_section: bool,
    /// Exploit mitigations the file was built with.
    pub hardening: Vec<Check>,
    /// Import hash (PE only, when it can be computed exactly).
    pub imphash: Option<String>,
    /// True for .NET assemblies.
    pub dotnet: bool,
}

#[derive(Debug, Clone)]
pub struct SectionInfo {
    pub name: String,
    /// Virtual address.
    pub addr: u64,
    pub size: u64,
    /// (offset, size) of the section's bytes in the file, if it has any
    /// (e.g. .bss doesn't). Used by the disassembler to slice the mmap.
    pub file_range: Option<(u64, u64)>,
    /// Human label: code / data / rodata / bss / ...
    pub kind: &'static str,
    /// Permissions from the section's own flags.
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

#[derive(Debug, Clone)]
pub struct SymbolInfo {
    pub name: String,
    pub addr: u64,
    pub size: u64,
    /// func / object / label / ...
    pub kind: &'static str,
    /// True if this came from the dynamic symbol table (.dynsym).
    pub dynamic: bool,
}

/// A memory-mapped binary plus its parse result.
///
/// A parse failure is NOT fatal: the raw bytes stay available (hex view and
/// strings still work on malformed files), we just can't show
/// format-specific data. `info` records the error message for the UI.
pub struct LoadedBinary {
    pub path: PathBuf,
    mmap: Mmap,
    pub info: Result<BinaryInfo, String>,
}

impl LoadedBinary {
    /// Open and mmap the file. Only I/O-level problems (missing file,
    /// no permission, empty file) are hard errors.
    pub fn load(path: &Path) -> Result<Self> {
        let file =
            File::open(path).with_context(|| format!("cannot open {}", path.display()))?;

        let len = file
            .metadata()
            .with_context(|| format!("cannot stat {}", path.display()))?
            .len();
        if len == 0 {
            anyhow::bail!("{} is empty", path.display());
        }

        // SAFETY: the map is read-only and we never modify the file while
        // it is mapped. If another process truncates it, reads could fault —
        // an accepted trade-off for not loading multi-GB binaries into RAM.
        let mmap = unsafe { Mmap::map(&file) }
            .with_context(|| format!("cannot mmap {}", path.display()))?;

        let info = parse_info(&mmap);

        Ok(Self {
            path: path.to_path_buf(),
            mmap,
            info,
        })
    }

    /// Raw file bytes.
    pub fn data(&self) -> &[u8] {
        &self.mmap
    }

    pub fn size(&self) -> u64 {
        self.mmap.len() as u64
    }

    /// True when the file parsed as a PE (Windows) binary.
    pub fn is_pe(&self) -> bool {
        matches!(
            &self.info,
            Ok(BinaryInfo {
                format: BinaryFormat::Pe,
                ..
            })
        )
    }

    /// Filename without directory, for the status bar.
    pub fn file_name(&self) -> String {
        self.path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| self.path.display().to_string())
    }
}

fn parse_info(data: &[u8]) -> Result<BinaryInfo, String> {
    let obj = match object::File::parse(data) {
        Ok(obj) => obj,
        Err(e) => return Err(e.to_string()),
    };

    let sections = obj
        .sections()
        .map(|s| {
            let kind = s.kind();
            let (read, write, execute) = section_perms(s.flags(), kind);
            SectionInfo {
                name: s.name().unwrap_or("<invalid utf-8>").to_string(),
                addr: s.address(),
                size: s.size(),
                file_range: s.file_range(),
                kind: kind_label(kind),
                read,
                write,
                execute,
            }
        })
        .collect();

    // Static symbols first, then dynamic. PE binaries usually have neither
    // (unless built with debug info) — an empty list is normal there.
    let mut symbols: Vec<SymbolInfo> = obj
        .symbols()
        .map(|s| symbol_info(&s, false))
        .chain(obj.dynamic_symbols().map(|s| symbol_info(&s, true)))
        .filter(|s| !s.name.is_empty())
        .collect();
    symbols.sort_by_key(|s| s.addr);

    Ok(BinaryInfo {
        format: obj.format(),
        arch: obj.architecture(),
        entry: obj.entry(),
        sections,
        symbols,
        imports: pe::extract(&obj),
        has_import_section: pe::has_import_section(&obj),
        hardening: hardening::inspect(&obj),
        imphash: hardening::imphash(&obj),
        dotnet: hardening::is_dotnet(&obj),
    })
}

fn symbol_info(sym: &object::Symbol, dynamic: bool) -> SymbolInfo {
    SymbolInfo {
        name: sym.name().unwrap_or("<invalid utf-8>").to_string(),
        addr: sym.address(),
        size: sym.size(),
        kind: symbol_kind_label(sym.kind()),
        dynamic,
    }
}

/// Exact R/W/X from the section header. A writable *and* executable section is
/// a classic packer symptom, and guessing from the section kind would hide it.
fn section_perms(flags: SectionFlags, kind: SectionKind) -> (bool, bool, bool) {
    match flags {
        SectionFlags::Elf { sh_flags } => {
            let has = |bit: u32| sh_flags & u64::from(bit) != 0;
            (has(elf::SHF_ALLOC), has(elf::SHF_WRITE), has(elf::SHF_EXECINSTR))
        }
        SectionFlags::Coff { characteristics } => {
            let has = |bit: u32| characteristics & bit != 0;
            (
                has(pe_flags::IMAGE_SCN_MEM_READ),
                has(pe_flags::IMAGE_SCN_MEM_WRITE),
                has(pe_flags::IMAGE_SCN_MEM_EXECUTE),
            )
        }
        _ => kind_perms(kind),
    }
}

/// Fallback for formats without per-section permission flags.
fn kind_perms(kind: SectionKind) -> (bool, bool, bool) {
    match kind {
        SectionKind::Text => (true, false, true),
        SectionKind::Data | SectionKind::UninitializedData | SectionKind::Tls => {
            (true, true, false)
        }
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyString => (true, false, false),
        _ => (false, false, false),
    }
}

fn kind_label(kind: SectionKind) -> &'static str {
    match kind {
        SectionKind::Text => "code",
        SectionKind::Data => "data",
        SectionKind::ReadOnlyData | SectionKind::ReadOnlyString => "rodata",
        SectionKind::UninitializedData => "bss",
        SectionKind::Tls => "tls",
        SectionKind::Debug => "debug",
        SectionKind::Metadata => "metadata",
        _ => "other",
    }
}

fn symbol_kind_label(kind: SymbolKind) -> &'static str {
    match kind {
        SymbolKind::Text => "func",
        SymbolKind::Data => "object",
        SymbolKind::Section => "section",
        SymbolKind::File => "file",
        SymbolKind::Label => "label",
        SymbolKind::Tls => "tls",
        _ => "other",
    }
}

pub fn format_name(format: BinaryFormat) -> &'static str {
    match format {
        BinaryFormat::Elf => "ELF",
        BinaryFormat::Pe => "PE",
        BinaryFormat::Coff => "COFF",
        BinaryFormat::MachO => "Mach-O",
        BinaryFormat::Wasm => "WASM",
        BinaryFormat::Xcoff => "XCOFF",
        _ => "unknown",
    }
}

pub fn arch_name(arch: Architecture) -> String {
    match arch {
        Architecture::X86_64 => "x86-64".into(),
        Architecture::I386 => "x86".into(),
        Architecture::Aarch64 => "ARM64".into(),
        Architecture::Arm => "ARM".into(),
        Architecture::Riscv64 => "RISC-V 64".into(),
        other => format!("{other:?}"),
    }
}

pub fn human_size(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KB", "MB", "GB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_sizes_at_unit_boundaries() {
        assert_eq!(human_size(0), "0 B");
        assert_eq!(human_size(1023), "1023 B");
        assert_eq!(human_size(1024), "1.0 KB");
        assert_eq!(human_size(1536), "1.5 KB");
        assert_eq!(human_size(1024 * 1024), "1.0 MB");
        assert_eq!(human_size(1024 * 1024 * 1024), "1.0 GB");
    }

    #[test]
    fn caps_at_largest_unit() {
        // 5 TB should read as GB rather than overflow the unit table.
        assert!(human_size(5 * 1024 * 1024 * 1024 * 1024).ends_with("GB"));
    }

    #[test]
    fn rejects_non_binary_input_gracefully() {
        // Parsing plain text must return Err, never panic.
        assert!(parse_info(b"this is not a binary file at all").is_err());
    }

    #[test]
    fn permissions_come_from_the_section_header() {
        let wx = pe_flags::IMAGE_SCN_MEM_WRITE | pe_flags::IMAGE_SCN_MEM_EXECUTE;
        let flags = SectionFlags::Coff { characteristics: wx };
        // The kind says "code" (r-x); the header says otherwise and wins.
        assert_eq!(section_perms(flags, SectionKind::Text), (false, true, true));
    }

    #[test]
    fn rejects_truncated_elf_header() {
        // Valid ELF magic but nothing after it — the classic malformed case.
        assert!(parse_info(b"\x7fELF").is_err());
    }
}
