//! Exploit mitigations: was this file built with the protections that make a
//! memory-safety bug hard to exploit?
//!
//! A missing mitigation is not a vulnerability. It means that if the program
//! does have one, exploiting it is easier.

use object::read::elf::{Dyn, ElfFile, FileHeader, ProgramHeader};
use object::read::pe::{ImageNtHeaders, ImageOptionalHeader, Import, PeFile};
use object::{elf, pe, File, LittleEndian as LE, Object, ObjectSymbol};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Yes,
    Partial,
    No,
    /// The file does not carry enough information to tell.
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
pub struct Check {
    pub name: &'static str,
    pub state: State,
    pub note: &'static str,
}

fn check(name: &'static str, state: State, note: &'static str) -> Check {
    Check { name, state, note }
}

fn yes_no(on: bool) -> State {
    if on {
        State::Yes
    } else {
        State::No
    }
}

pub fn inspect(file: &File) -> Vec<Check> {
    match file {
        File::Elf32(f) => inspect_elf(f),
        File::Elf64(f) => inspect_elf(f),
        File::Pe32(f) => inspect_pe(f, false),
        File::Pe64(f) => inspect_pe(f, true),
        _ => Vec::new(),
    }
}

fn inspect_elf<H: FileHeader>(file: &ElfFile<H>) -> Vec<Check> {
    let endian = file.endian();
    let headers = file.elf_program_headers();
    // Relocatable objects (.o) have no program headers: nothing to assess yet.
    if headers.is_empty() {
        return Vec::new();
    }

    let pie = file.elf_header().e_type(endian) == elf::ET_DYN;

    // Without a PT_GNU_STACK header the kernel falls back to an executable
    // stack on x86, so "absent" counts as "no".
    let nx = headers
        .iter()
        .find(|p| p.p_type(endian) == elf::PT_GNU_STACK)
        .is_some_and(|p| p.p_flags(endian) & elf::PF_X == 0);

    let has_relro = headers.iter().any(|p| p.p_type(endian) == elf::PT_GNU_RELRO);
    let dynamic =
        headers.iter().find_map(|p| p.dynamic(endian, file.data()).ok().flatten()).unwrap_or_default();
    let bind_now = dynamic.iter().any(|d| {
        let value: u64 = d.d_val(endian).into();
        match d.tag32(endian) {
            Some(elf::DT_BIND_NOW) => true,
            Some(elf::DT_FLAGS) => value & u64::from(elf::DF_BIND_NOW) != 0,
            Some(elf::DT_FLAGS_1) => value & u64::from(elf::DF_1_NOW) != 0,
            _ => false,
        }
    });
    let relro = match (has_relro, bind_now) {
        (true, true) => State::Yes,
        (true, false) => State::Partial,
        _ => State::No,
    };

    let mut names = file.symbols().chain(file.dynamic_symbols()).peekable();
    let no_symbols = names.peek().is_none();
    let canary = if names.any(|s| s.name().is_ok_and(|n| n.starts_with("__stack_chk_fail"))) {
        State::Yes
    } else if no_symbols {
        State::Unknown
    } else {
        State::No
    };

    vec![
        check("PIE", yes_no(pie), "code loads at a random address"),
        check("NX", yes_no(nx), "stack is not executable"),
        check("RELRO", relro, "function pointer table is read-only"),
        check("Canary", canary, "stack overflows are detected"),
    ]
}

fn inspect_pe<Pe: ImageNtHeaders>(file: &PeFile<Pe>, is_64: bool) -> Vec<Check> {
    let headers = file.nt_headers();
    let flags = headers.optional_header().dll_characteristics();
    let has = |bit: u16| flags & bit != 0;

    // DYNAMIC_BASE does nothing if the relocations it needs were stripped.
    let stripped = headers.file_header().characteristics.get(LE) & pe::IMAGE_FILE_RELOCS_STRIPPED;
    let aslr = has(pe::IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE) && stripped == 0;

    let signed = file.data_directory(pe::IMAGE_DIRECTORY_ENTRY_SECURITY).is_some_and(|d| d.size.get(LE) > 0);

    let mut checks = vec![
        check("ASLR", yes_no(aslr), "code loads at a random address"),
        check("DEP", yes_no(has(pe::IMAGE_DLLCHARACTERISTICS_NX_COMPAT)), "data is not executable"),
        check("CFG", yes_no(has(pe::IMAGE_DLLCHARACTERISTICS_GUARD_CF)), "indirect calls are validated"),
    ];
    if is_64 {
        checks.push(check(
            "HighEntropyVA",
            yes_no(has(pe::IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA)),
            "64-bit address randomisation",
        ));
    }
    checks.push(check("Signature", yes_no(signed), "embedded signature present (not verified)"));
    checks
}

/// True when a PE carries a .NET header: its code is bytecode, not x86.
pub fn is_dotnet(file: &File) -> bool {
    let dir = pe::IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR;
    match file {
        File::Pe32(f) => f.data_directory(dir),
        File::Pe64(f) => f.data_directory(dir),
        _ => None,
    }
    .is_some_and(|d| d.virtual_address.get(LE) != 0)
}

/// Import hash: MD5 of the ordered import list, compatible with `pefile` and
/// VirusTotal. Samples of one malware family often share it.
///
/// Returns `None` if the import table is damaged. A slightly wrong hash is
/// worse than none, because it silently never matches anything.
pub fn imphash(file: &File) -> Option<String> {
    match file {
        File::Pe32(f) => imphash_of(f),
        File::Pe64(f) => imphash_of(f),
        _ => None,
    }
}

fn imphash_of<Pe: ImageNtHeaders>(file: &PeFile<Pe>) -> Option<String> {
    use md5::{Digest, Md5};

    let table = file.import_table().ok()??;
    let mut descriptors = table.descriptors().ok()?;
    let mut entries = Vec::new();

    while let Some(descriptor) = descriptors.next().ok()? {
        let library = table.name(descriptor.name.get(LE)).ok()?;
        let library = String::from_utf8_lossy(library).to_ascii_lowercase();
        let stem = match library.rsplit_once('.') {
            Some((stem, "dll" | "ocx" | "sys")) => stem,
            _ => &library,
        };

        let mut address = descriptor.original_first_thunk.get(LE);
        if address == 0 {
            address = descriptor.first_thunk.get(LE);
        }
        let mut thunks = table.thunks(address).ok()?;
        while let Some(thunk) = thunks.next::<Pe>().ok()? {
            let function = match table.import::<Pe>(thunk).ok()? {
                Import::Name(_, name) => String::from_utf8_lossy(name).to_ascii_lowercase(),
                Import::Ordinal(n) => match super::ordinals::name(stem, n) {
                    Some(name) => name.to_ascii_lowercase(),
                    None => format!("ord{n}"),
                },
            };
            entries.push(format!("{stem}.{function}"));
        }
    }

    if entries.is_empty() {
        return None;
    }
    Some(crate::triage::hashes::hex(&Md5::digest(entries.join(","))))
}
