//! Printable string scanner.
//!
//! Two passes over the raw bytes:
//! - ASCII: maximal runs of printable bytes (0x20..=0x7E), min 4 chars.
//! - UTF-16LE (PE binaries): runs of `printable_ascii, 0x00` byte pairs.
//!   Windows uses UTF-16 internally, so PE string data (paths, registry
//!   keys, URLs) is often invisible to a plain ASCII scan.
//!
//! The UTF-16 detector only catches ASCII-range characters — real-world
//! non-Latin strings are missed. Good enough for triage; a known limitation
//! worth stating in the README.

pub const MIN_LEN: usize = 4;

/// Upper bound on results. A large binary can contain millions of strings;
/// past this point the list is unreadable anyway and the memory/scan cost
/// stops being worth it. `ScanResult::truncated` tells the UI to say so.
pub const MAX_RESULTS: usize = 200_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Encoding {
    Ascii,
    Utf16Le,
}

impl Encoding {
    pub fn tag(self) -> &'static str {
        match self {
            Encoding::Ascii => "ascii",
            Encoding::Utf16Le => "utf16",
        }
    }
}

#[derive(Debug, Clone)]
pub struct FoundString {
    /// File offset where the string starts.
    pub offset: usize,
    pub encoding: Encoding,
    pub text: String,
}

pub struct ScanResult {
    pub strings: Vec<FoundString>,
    /// True if [`MAX_RESULTS`] was hit and results were cut short.
    pub truncated: bool,
}

/// Scan `data` for strings, sorted by file offset.
pub fn scan(data: &[u8], include_utf16: bool) -> ScanResult {
    let mut out = scan_ascii(data);
    if include_utf16 {
        out.extend(scan_utf16le(data));
        out.sort_by_key(|s| s.offset);
    }

    let truncated = out.len() > MAX_RESULTS;
    if truncated {
        out.truncate(MAX_RESULTS);
    }
    ScanResult {
        strings: out,
        truncated,
    }
}

fn is_printable(b: u8) -> bool {
    (0x20..=0x7e).contains(&b)
}

fn scan_ascii(data: &[u8]) -> Vec<FoundString> {
    let mut out = Vec::new();
    let mut run_start: Option<usize> = None;

    let emit = |start: usize, end: usize, out: &mut Vec<FoundString>| {
        if end - start >= MIN_LEN {
            out.push(FoundString {
                offset: start,
                encoding: Encoding::Ascii,
                // Bytes are all printable ASCII, so this never allocates
                // replacement chars; lossy just avoids an unwrap.
                text: String::from_utf8_lossy(&data[start..end]).into_owned(),
            });
        }
    };

    for (i, &b) in data.iter().enumerate() {
        if is_printable(b) {
            run_start.get_or_insert(i);
        } else if let Some(start) = run_start.take() {
            emit(start, i, &mut out);
        }
    }
    if let Some(start) = run_start {
        emit(start, data.len(), &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ascii_texts(data: &[u8]) -> Vec<String> {
        scan(data, false).strings.into_iter().map(|s| s.text).collect()
    }

    #[test]
    fn finds_ascii_run_with_correct_offset() {
        // 3 junk bytes, then "hello", then a NUL.
        let data = b"\x00\x01\x02hello\x00";
        let found = scan(data, false).strings;
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].text, "hello");
        assert_eq!(found[0].offset, 3);
        assert_eq!(found[0].encoding, Encoding::Ascii);
    }

    #[test]
    fn rejects_runs_shorter_than_min_len() {
        // "abc" is 3 chars, below MIN_LEN; "abcd" is exactly at it.
        assert!(ascii_texts(b"\x00abc\x00").is_empty());
        assert_eq!(ascii_texts(b"\x00abcd\x00"), vec!["abcd"]);
    }

    #[test]
    fn handles_string_touching_end_of_data() {
        // No terminator: the final run must still be emitted.
        assert_eq!(ascii_texts(b"\x00trailing"), vec!["trailing"]);
    }

    #[test]
    fn splits_on_non_printable_bytes() {
        assert_eq!(ascii_texts(b"first\ncorridor"), vec!["first", "corridor"]);
    }

    #[test]
    fn finds_utf16le_strings() {
        // "C:\\temp" as UTF-16LE: each ASCII char followed by 0x00.
        let mut data = Vec::new();
        for c in "C:\\temp".chars() {
            data.push(c as u8);
            data.push(0);
        }
        let found = scan(&data, true).strings;
        let utf16: Vec<_> = found
            .iter()
            .filter(|s| s.encoding == Encoding::Utf16Le)
            .collect();
        assert_eq!(utf16.len(), 1);
        assert_eq!(utf16[0].text, "C:\\temp");
        assert_eq!(utf16[0].offset, 0);
    }

    #[test]
    fn utf16_pass_is_opt_in() {
        let data = b"a\0b\0c\0d\0e\0";
        assert!(scan(data, false)
            .strings
            .iter()
            .all(|s| s.encoding == Encoding::Ascii));
        assert!(scan(data, true)
            .strings
            .iter()
            .any(|s| s.encoding == Encoding::Utf16Le));
    }

    #[test]
    fn results_are_sorted_by_offset() {
        let mut data = b"plain_ascii_string".to_vec();
        for c in "wide".chars() {
            data.push(c as u8);
            data.push(0);
        }
        let found = scan(&data, true).strings;
        assert!(found.windows(2).all(|w| w[0].offset <= w[1].offset));
    }

    #[test]
    fn empty_input_yields_nothing() {
        assert!(scan(b"", true).strings.is_empty());
        assert!(!scan(b"", true).truncated);
    }
}

fn scan_utf16le(data: &[u8]) -> Vec<FoundString> {
    let mut out = Vec::new();
    let mut i = 0;

    while i + 1 < data.len() {
        if is_printable(data[i]) && data[i + 1] == 0 {
            let start = i;
            let mut text = String::new();
            while i + 1 < data.len() && is_printable(data[i]) && data[i + 1] == 0 {
                text.push(data[i] as char);
                i += 2;
            }
            if text.chars().count() >= MIN_LEN {
                out.push(FoundString {
                    offset: start,
                    encoding: Encoding::Utf16Le,
                    text,
                });
            }
        } else {
            i += 1;
        }
    }
    out
}
