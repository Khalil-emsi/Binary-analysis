//! binspect: triage of suspicious binaries and security audit of source code.
//!
//! - [`binary`] parses ELF/PE files and extracts raw facts.
//! - [`triage`] turns those facts into findings, indicators and draft rules.
//! - [`audit`] scans source trees for vulnerabilities, secrets and known CVEs.
//! - [`app`] and [`ui`] are the interactive terminal interface.
//! - [`render`] prints both kinds of result as text.

pub mod app;
pub mod audit;
pub mod binary;
pub mod render;
pub mod severity;
pub mod triage;
pub mod ui;
