//! Binary parsing: loading, format detection, and format-specific extraction.

pub mod disasm;
mod loader;
pub mod pe;
pub mod refs;
pub mod strings;

pub use loader::{arch_name, format_name, human_size, BinaryInfo, LoadedBinary, SectionInfo};
