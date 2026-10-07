//! Linear-sweep disassembly of the first executable section via iced-x86.
//!
//! Linear sweep decodes instructions back-to-back from the start of the
//! section. It's simple and covers 100% of the section, but has a known
//! weakness: data embedded in the code stream (jump tables, padding,
//! alignment bytes) gets decoded as garbage instructions, and the decoder
//! may resynchronize a few instructions late afterwards. The alternative —
//! recursive descent, following actual control flow from the entry point —
//! misses code only reachable through indirect jumps. Real tools (IDA,
//! Ghidra) combine both plus heuristics. For triage, linear sweep is the
//! right simplicity/coverage trade-off. (README material.)

use std::collections::{HashMap, HashSet};

use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, OpKind,
};
use object::Architecture;

use super::BinaryInfo;

pub struct DisasmLine {
    /// Virtual address of the instruction.
    pub addr: u64,
    /// Raw instruction bytes as hex text.
    pub bytes: String,
    /// Formatted mnemonic + operands (Intel syntax).
    pub text: String,
    /// Direct branch/call target, if this is one and the target is knowable
    /// statically (indirect jumps like `jmp rax` have no static target).
    pub target: Option<u64>,
    /// True if some other instruction jumps/calls here.
    pub is_target: bool,
}

/// Cap on decoded instructions. A 50 MB .text section decodes to millions of
/// lines; each carries two heap strings, so the memory cost is what bites,
/// not the decode speed. Truncation is surfaced in the UI rather than hidden.
pub const MAX_INSTRUCTIONS: usize = 500_000;

pub struct Disassembly {
    /// Name of the section that was swept (usually .text).
    pub section: String,
    pub lines: Vec<DisasmLine>,
    /// True if [`MAX_INSTRUCTIONS`] was reached.
    pub truncated: bool,
    /// addr -> index into `lines`, for Enter-navigation.
    index: HashMap<u64, usize>,
}

impl Disassembly {
    pub fn index_of(&self, addr: u64) -> Option<usize> {
        self.index.get(&addr).copied()
    }
}

pub fn disassemble(data: &[u8], info: &BinaryInfo) -> Result<Disassembly, String> {
    let bitness = match info.arch {
        Architecture::X86_64 => 64,
        Architecture::I386 => 32,
        other => {
            return Err(format!(
                "disassembly supports x86/x86-64 only (this file is {other:?})"
            ))
        }
    };

    // Prefer .text — it's where the program's own code lives. Fall back to
    // the first executable section with bytes (on ELF that would otherwise
    // be .init, which is just compiler boilerplate).
    let usable = |s: &&super::SectionInfo| s.execute && s.size > 0 && s.file_range.is_some();
    let section = info
        .sections
        .iter()
        .find(|s| s.name == ".text" && usable(s))
        .or_else(|| info.sections.iter().find(usable))
        .ok_or("no executable section found")?;

    // Clamp to the mmap so a truncated/malformed file can't cause an
    // out-of-bounds slice.
    let (off, size) = section.file_range.unwrap();
    let start = (off as usize).min(data.len());
    let end = (off.saturating_add(size) as usize).min(data.len());
    let code = &data[start..end];
    if code.is_empty() {
        return Err(format!("section {} has no bytes in file", section.name));
    }

    let mut decoder = Decoder::with_ip(bitness, code, section.addr, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    formatter.options_mut().set_space_after_operand_separator(true);

    let mut lines = Vec::new();
    let mut index = HashMap::new();
    let mut inst = Instruction::default();
    let mut text = String::new();

    while decoder.can_decode() && lines.len() < MAX_INSTRUCTIONS {
        decoder.decode_out(&mut inst);
        text.clear();
        formatter.format(&inst, &mut text);

        let rel = (inst.ip() - section.addr) as usize;
        let raw = &code[rel..rel + inst.len()];

        index.insert(inst.ip(), lines.len());
        lines.push(DisasmLine {
            addr: inst.ip(),
            bytes: hex_bytes(raw),
            text: text.clone(),
            target: direct_target(&inst),
            is_target: false,
        });
    }

    // Second pass: mark every line that is the destination of a direct
    // branch/call, so the UI can flag it.
    let targets: HashSet<u64> = lines.iter().filter_map(|l| l.target).collect();
    for line in &mut lines {
        line.is_target = targets.contains(&line.addr);
    }

    Ok(Disassembly {
        section: section.name.clone(),
        truncated: lines.len() >= MAX_INSTRUCTIONS,
        lines,
        index,
    })
}

/// Static branch/call target, when the operand encodes it directly.
fn direct_target(inst: &Instruction) -> Option<u64> {
    match inst.flow_control() {
        FlowControl::UnconditionalBranch | FlowControl::ConditionalBranch | FlowControl::Call => {
            match inst.op0_kind() {
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64 => {
                    Some(inst.near_branch_target())
                }
                _ => None, // indirect: jmp rax, call [rip+...], etc.
            }
        }
        _ => None,
    }
}

fn hex_bytes(raw: &[u8]) -> String {
    raw.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}
