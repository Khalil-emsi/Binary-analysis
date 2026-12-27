//! Text hidden from a plain strings scan: single-byte XOR and Base64.
//!
//! XOR search does not try 255 keys. XOR-ing two neighbouring bytes cancels
//! the key: `(a^k) ^ (b^k) == a^b`. So the *differences* between neighbouring
//! bytes of a known word survive encoding, and one pass finds the word under
//! every key at once. The key then falls out of the first byte.

use serde::Serialize;

use crate::binary::strings::{Encoding, FoundString};

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Hidden {
    pub offset: usize,
    /// "xor 0x2a" or "base64".
    pub method: String,
    pub text: String,
}

/// Words worth finding in hidden form. Each is at least 7 bytes, so a chance
/// match in random data needs 6 byte differences to line up (1 in 2^48).
const MARKERS: &[&str] = &[
    "http://",
    "https://",
    "cmd.exe /",
    "powershell",
    "SOFTWARE\\Microsoft\\Windows",
    "\\AppData\\",
    "User-Agent:",
    "This program cannot be run",
];

const MAX_TEXT: usize = 256;

pub fn find(data: &[u8], strings: &[FoundString]) -> Vec<Hidden> {
    let mut out = find_xor(data);
    out.extend(find_base64(strings));
    out.sort_by_key(|h| h.offset);
    out
}

/// Every place `word` occurs under a non-zero single-byte XOR key.
pub fn xor_occurrences(data: &[u8], word: &[u8]) -> Vec<(usize, u8)> {
    if word.len() < 2 || data.len() < word.len() {
        return Vec::new();
    }
    let first_delta = word[0] ^ word[1];
    // Key 0x20 only flips letter case, so a word made of letters "decodes"
    // from its own upper-case spelling. That is not obfuscation.
    let only_letters = word.iter().all(u8::is_ascii_alphabetic);

    (0..=data.len() - word.len())
        .filter(|&i| data[i] ^ data[i + 1] == first_delta)
        .filter_map(|i| {
            let key = data[i] ^ word[0];
            let matches = key != 0
                && !(key == 0x20 && only_letters)
                && word.iter().zip(&data[i..]).all(|(w, d)| w ^ key == *d);
            matches.then_some((i, key))
        })
        .collect()
}

fn find_xor(data: &[u8]) -> Vec<Hidden> {
    let mut out: Vec<Hidden> = Vec::new();
    for marker in MARKERS {
        for (offset, key) in xor_occurrences(data, marker.as_bytes()) {
            let text = decode_run(&data[offset..], key, marker);
            out.push(Hidden { offset, method: format!("xor 0x{key:02x}"), text });
        }
    }
    // One long string can contain several markers; keep only the outermost.
    out.sort_by_key(|h| (h.offset, std::cmp::Reverse(h.text.len())));
    let mut end = 0;
    out.retain(|h| {
        let keep = h.offset >= end;
        if keep {
            end = h.offset + h.text.len();
        }
        keep
    });
    out
}

fn decode_run(data: &[u8], key: u8, marker: &str) -> String {
    let is_url = marker.contains("://");
    let mut text = marker.to_string();
    for (i, &raw) in data.iter().enumerate().take(MAX_TEXT).skip(marker.len()) {
        let c = raw ^ key;
        // A raw zero is usually the terminator of the encoded array. It is
        // only text if the key itself is a plausible character for a URL or
        // command, and more text follows.
        let key_is_text = key.is_ascii_alphanumeric() || b" ./:-_\\".contains(&key);
        let more_follows = || {
            let next = data[i..].iter().take(4).find(|b| **b != 0);
            next.is_some_and(|b| is_text(b ^ key))
        };
        let terminator = raw == 0 && !(key_is_text && more_follows());
        if terminator || !is_text(c) || (is_url && matches!(c, b' ' | b'"' | b'<' | b'>')) {
            break;
        }
        text.push(c as char);
    }
    text
}

fn is_text(c: u8) -> bool {
    (0x20..=0x7e).contains(&c)
}

fn find_base64(strings: &[FoundString]) -> Vec<Hidden> {
    let mut out = Vec::new();
    for s in strings {
        for run in s.text.split(|c: char| !is_base64_char(c)) {
            if run.len() < 16 {
                continue;
            }
            let bytes = decode_base64(&run[..run.len().min(4096)]);
            // PowerShell's -EncodedCommand is Base64 over UTF-16.
            let zeros = bytes.iter().filter(|b| **b == 0).count();
            let bytes: Vec<u8> =
                if zeros * 3 > bytes.len() { bytes.into_iter().filter(|b| *b != 0).collect() } else { bytes };
            let decoded: String =
                bytes.iter().map(|&b| if is_text(b) { b as char } else { '\u{0}' }).collect();
            let Some(start) = MARKERS.iter().filter_map(|m| decoded.find(m)).min() else {
                continue;
            };
            let text: String =
                decoded[start..].chars().take_while(|c| *c != '\u{0}').take(MAX_TEXT).collect();
            let step = if s.encoding == Encoding::Utf16Le { 2 } else { 1 };
            let position = run.as_ptr() as usize - s.text.as_ptr() as usize;
            out.push(Hidden { offset: s.offset + position * step, method: "base64".into(), text });
        }
    }
    out
}

fn is_base64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/'
}

fn decode_base64(text: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            _ => 63,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::strings;

    fn xor(text: &str, key: u8) -> Vec<u8> {
        text.bytes().map(|b| b ^ key).collect()
    }

    #[test]
    fn recovers_url_under_every_key() {
        let url = "http://198.51.100.24/stage2.bin";
        for key in 1..=255u8 {
            let mut data = vec![0u8; 5];
            data.extend(xor(url, key));
            data.extend([0, 0, 0]);
            let found = find_xor(&data);
            assert_eq!(found.len(), 1, "key {key:#x}");
            // When the last letter equals the key it is stored as zero, just
            // like the terminator, and cannot be told apart from it.
            let expected = if key == b'n' { &url[..url.len() - 1] } else { url };
            assert_eq!(found[0].text, expected, "key {key:#x}");
            assert_eq!(found[0].offset, 5);
        }
    }

    #[test]
    fn plain_text_is_not_hidden() {
        assert!(find_xor(b"http://example.com/ and POWERSHELL and powershell").is_empty());
    }

    #[test]
    fn nested_markers_give_one_result() {
        let data = xor("cmd.exe /c powershell -w hidden", 0x55);
        let found = find_xor(&data);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].text, "cmd.exe /c powershell -w hidden");
    }

    #[test]
    fn finds_base64_plain_and_utf16() {
        // "http://evil.example/a" and UTF-16LE "powershell iex"
        let data = b"\x00aHR0cDovL2V2aWwuZXhhbXBsZS9h\x00cABvAHcAZQByAHMAaABlAGwAbAAgAGkAZQB4AA\x00";
        let found = find_base64(&strings::scan(data, false).strings);
        let texts: Vec<_> = found.iter().map(|h| h.text.as_str()).collect();
        assert_eq!(texts, ["http://evil.example/a", "powershell iex"]);
        assert_eq!(found[0].offset, 1);
    }

    #[test]
    fn short_or_empty_input_is_safe() {
        assert!(find_xor(b"").is_empty());
        assert!(find_xor(b"h").is_empty());
        assert!(xor_occurrences(b"abc", b"a").is_empty());
    }
}
