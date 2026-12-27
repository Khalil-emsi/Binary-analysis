//! Source text prepared for matching.
//!
//! Searching raw source for `eval(` also finds it in comments, docstrings and
//! messages. So each file gets two extra copies of the *same length*, where
//! unwanted bytes become spaces: one without comments, and one without
//! comments or string contents. Offsets are valid in all copies.

use std::cell::OnceCell;
use std::ops::Range;
use std::path::Path;

use super::flow::Assignments;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Lang {
    Python,
    /// JavaScript and TypeScript, including JSX/TSX.
    Js,
    Php,
    Java,
    /// C and C++.
    C,
    Go,
}

impl Lang {
    pub fn from_path(path: &Path) -> Option<Lang> {
        let ext = path.extension()?.to_str()?.to_ascii_lowercase();
        Some(match ext.as_str() {
            "py" | "pyw" => Lang::Python,
            "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts" => Lang::Js,
            "php" => Lang::Php,
            "java" => Lang::Java,
            "c" | "h" | "cc" | "cpp" | "cxx" | "hpp" | "hh" => Lang::C,
            "go" => Lang::Go,
            _ => return None,
        })
    }
}

pub struct Source {
    pub lang: Lang,
    pub raw: String,
    /// Comments blanked, strings kept.
    pub text: String,
    /// Comments and string contents blanked; quotes kept.
    pub code: String,
    line_starts: Vec<usize>,
    assignments: OnceCell<Assignments>,
}

impl Source {
    pub fn new(lang: Lang, raw: String) -> Self {
        let mut text = raw.clone().into_bytes();
        let mut code = text.clone();
        for region in regions(lang, raw.as_bytes()) {
            if region.is_comment {
                blank(&mut code[region.range.clone()]);
                blank(&mut text[region.range]);
            } else {
                // A newline inside a string does not end the statement.
                code[region.range].fill(b' ');
            }
        }
        // Regions are delimited by ASCII bytes, so no character is ever cut
        // in half and both copies stay valid UTF-8.
        let line_starts = std::iter::once(0)
            .chain(raw.bytes().enumerate().filter(|(_, b)| *b == b'\n').map(|(i, _)| i + 1))
            .collect();
        Source {
            lang,
            text: String::from_utf8(text).unwrap_or_else(|_| raw.clone()),
            code: String::from_utf8(code).unwrap_or_else(|_| raw.clone()),
            raw,
            line_starts,
            assignments: OnceCell::new(),
        }
    }

    pub fn assignments(&self) -> &Assignments {
        self.assignments.get_or_init(|| Assignments::index(&self.code))
    }

    /// 1-based line number of a byte offset.
    pub fn line(&self, offset: usize) -> usize {
        self.line_starts.partition_point(|s| *s <= offset)
    }

    pub fn line_text(&self, line: usize) -> &str {
        self.raw.lines().nth(line - 1).unwrap_or("")
    }

    /// Given the offset just after `(`, the ranges of each argument.
    pub fn arguments(&self, open: usize) -> Vec<Range<usize>> {
        let mut out = Vec::new();
        let mut depth = 0usize;
        let mut start = open;
        for (i, b) in self.code.bytes().enumerate().skip(open).take(8000) {
            match b {
                b'(' | b'[' | b'{' => depth += 1,
                b')' | b']' | b'}' if depth == 0 => {
                    if !self.code[start..i].trim().is_empty() {
                        out.push(start..i);
                    }
                    return out;
                }
                b')' | b']' | b'}' => depth -= 1,
                b',' if depth == 0 => {
                    out.push(start..i);
                    start = i + 1;
                }
                _ => {}
            }
        }
        // Unbalanced (syntax error or huge call): nothing reliable to say.
        Vec::new()
    }

    /// The rest of the statement starting at `from`: up to `;`, or a newline
    /// outside brackets, or a bracket that closes an outer scope.
    pub fn statement(&self, from: usize) -> Range<usize> {
        let mut depth = 0usize;
        let needs_semicolon = !matches!(self.lang, Lang::Python | Lang::Js | Lang::Go);
        let bytes = self.code.as_bytes();
        let end = (from..bytes.len().min(from + 8000))
            .find(|&i| match bytes[i] {
                b'(' | b'[' | b'{' => {
                    depth += 1;
                    false
                }
                b')' | b']' | b'}' if depth == 0 => true,
                b')' | b']' | b'}' => {
                    depth -= 1;
                    false
                }
                b';' => depth == 0,
                b'?' if self.lang == Lang::Php => bytes[i..].starts_with(b"?>"),
                b'\n' => depth == 0 && !needs_semicolon && !self.continues(from, i),
                _ => false,
            })
            .unwrap_or(bytes.len().min(from + 8000));
        // The cap may land inside a multi-byte character of a string.
        let end = (end..=self.text.len()).find(|&e| self.text.is_char_boundary(e)).unwrap_or(from);
        from..end
    }

    /// Does the expression carry on past the newline at `i`?
    fn continues(&self, from: usize, i: usize) -> bool {
        let before = self.code[from..i].trim_end();
        let after = self.code[i..].trim_start();
        before.is_empty()
            || before.ends_with(['+', '\\', ',', '(', '='])
            || (self.lang == Lang::Js && after.starts_with(['+', '.']))
    }
}

fn blank(bytes: &mut [u8]) {
    for b in bytes {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

struct Region {
    range: Range<usize>,
    is_comment: bool,
}

/// Comments and the insides of string literals.
fn regions(lang: Lang, s: &[u8]) -> Vec<Region> {
    let mut out = Vec::new();
    let mut i = 0;
    // Last meaningful byte: tells a JS regex literal from a division.
    let mut previous = b'\n';
    let hash_comments = matches!(lang, Lang::Python | Lang::Php);
    let slash_comments = lang != Lang::Python;

    // Outside <?php ... ?> a PHP file is plain HTML.
    let html_until = |from: usize| {
        let end = find(s, from, b"<?").unwrap_or(s.len());
        Region { range: from..end, is_comment: true }
    };
    let has_tags = lang == Lang::Php && find(s, 0, b"<?").is_some();
    if has_tags {
        let html = html_until(0);
        i = html.range.end;
        out.push(html);
    }

    while i < s.len() {
        let rest = &s[i..];
        let line_end = || {
            let newline = rest.iter().position(|b| *b == b'\n').map_or(s.len(), |n| i + n);
            // A closing tag also ends a PHP line comment.
            match find(&s[..newline], i, b"?>") {
                Some(tag) if has_tags => tag,
                _ => newline,
            }
        };
        if has_tags && rest.starts_with(b"?>") {
            let html = html_until(i + 2);
            i = html.range.end;
            out.push(html);
            continue;
        }
        if lang == Lang::Php && rest.starts_with(b"<<<") {
            if let Some(body) = heredoc(s, i) {
                i = body.end;
                out.push(Region { range: body, is_comment: false });
                previous = b'"';
                continue;
            }
        }

        if (hash_comments && s[i] == b'#' && !rest.starts_with(b"#["))
            || (slash_comments && rest.starts_with(b"//"))
        {
            let end = line_end();
            out.push(Region { range: i..end, is_comment: true });
            i = end;
        } else if slash_comments && rest.starts_with(b"/*") {
            let end = find(s, i + 2, b"*/").map_or(s.len(), |e| e + 2);
            out.push(Region { range: i..end, is_comment: true });
            i = end;
        } else if lang == Lang::Python && (rest.starts_with(b"\"\"\"") || rest.starts_with(b"'''")) {
            let end = find(s, i + 3, &rest[..3]).unwrap_or(s.len());
            out.push(Region { range: i + 3..end, is_comment: false });
            i = (end + 3).min(s.len());
            previous = b'"';
        } else if matches!(s[i], b'"' | b'\'') || (s[i] == b'`' && matches!(lang, Lang::Js | Lang::Go)) {
            let quote = s[i];
            let multiline = quote == b'`' || lang == Lang::Php;
            let escapes = !(quote == b'`' && lang == Lang::Go);
            let end = string_end(s, i + 1, quote, multiline, escapes);
            out.push(Region { range: i + 1..end, is_comment: false });
            i = (end + 1).min(s.len());
            previous = quote;
        } else if lang == Lang::Js && s[i] == b'/' && starts_regex(s, i, previous) {
            let end = regex_end(s, i + 1);
            out.push(Region { range: i + 1..end, is_comment: false });
            i = (end + 1).min(s.len());
            previous = b'/';
        } else {
            if !s[i].is_ascii_whitespace() {
                previous = s[i];
            }
            i += 1;
        }
    }
    out
}

/// Body of a PHP `<<<EOF` string starting at `i`.
fn heredoc(s: &[u8], i: usize) -> Option<Range<usize>> {
    let line = find(s, i, b"\n")?;
    let name = s[i + 3..line].trim_ascii();
    let name = name.strip_prefix(b"\"").or(name.strip_prefix(b"'")).unwrap_or(name);
    let name = name.strip_suffix(b"\"").or(name.strip_suffix(b"'")).unwrap_or(name);
    if name.is_empty() || !name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_') {
        return None;
    }
    let mut start = line + 1;
    while start < s.len() {
        let end = find(s, start, b"\n").unwrap_or(s.len());
        let closes = s[start..end].trim_ascii_start().strip_prefix(name);
        if closes.is_some_and(|r| !r.first().is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')) {
            return Some(line + 1..start);
        }
        start = end + 1;
    }
    None
}

fn find(s: &[u8], from: usize, needle: &[u8]) -> Option<usize> {
    let from = from.min(s.len());
    s[from..].windows(needle.len()).position(|w| w == needle).map(|p| from + p)
}

fn string_end(s: &[u8], from: usize, quote: u8, multiline: bool, escapes: bool) -> usize {
    let mut i = from;
    while i < s.len() {
        match s[i] {
            b'\\' if escapes => i += 1,
            b if b == quote => return i,
            // An unterminated quote (an apostrophe in JSX text, say) must not
            // swallow the rest of the file.
            b'\n' if !multiline => return i,
            _ => {}
        }
        i += 1;
    }
    s.len()
}

fn starts_regex(s: &[u8], i: usize, previous: u8) -> bool {
    let after_keyword = s[..i].trim_ascii_end().ends_with(b"return");
    after_keyword || b"(,=:[!&|?{};\n".contains(&previous)
}

fn regex_end(s: &[u8], from: usize) -> usize {
    let (mut i, mut in_class) = (from, false);
    while i < s.len() && s[i] != b'\n' {
        match s[i] {
            b'\\' => i += 1,
            b'[' => in_class = true,
            b']' => in_class = false,
            b'/' if !in_class => return i,
            _ => {}
        }
        i += 1;
    }
    i.min(s.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn code(lang: Lang, s: &str) -> String {
        let src = Source::new(lang, s.to_string());
        assert_eq!(src.code.len(), s.len());
        assert_eq!(src.text.len(), s.len());
        src.code
    }

    #[test]
    fn hides_calls_in_comments_and_strings() {
        for (lang, s) in [
            (Lang::Python, "# eval(x)\n\"\"\"eval(x)\"\"\"\n'eval(x)' \"\\\"eval(x)\""),
            (Lang::Js, "// eval(x)\n/* eval(x)\n */ `eval(x)` 'it\\'s eval(x)'"),
            (Lang::Php, "# eval(x)\n// eval(x)\n'multi\nline eval(x)'"),
            (Lang::C, "// eval(x)\n\"eval(x)\" /* eval(x) */"),
            (Lang::Go, "`raw \\` + `eval(x)`"),
        ] {
            assert!(!code(lang, s).contains("eval"), "{lang:?}: {}", code(lang, s));
        }
    }

    #[test]
    fn keeps_code_after_tricky_tokens() {
        // A quote inside a regex, an apostrophe in JSX, a URL in a string.
        assert!(code(Lang::Js, "a = /['\"]/; eval(x)").contains("eval(x)"));
        assert!(code(Lang::Js, "<p>don't</p>\neval(x)").contains("eval(x)"));
        assert!(code(Lang::Js, "u = 'http://a'; eval(x)").contains("eval(x)"));
        assert!(code(Lang::Js, "a = b / c; eval(x) / 2").contains("eval(x)"));
        assert!(code(Lang::C, "char c = '\"'; gets(x);").contains("gets(x)"));
    }

    #[test]
    fn php_html_and_heredocs_are_not_code() {
        let s = "<p>system (it's)</p>\n<?php a(); // x ?>\nit's eval(\n<?= b() ?>\n<?php $t = <<<EOF\nit's eval(x)\nEOF;\nc();";
        let c = code(Lang::Php, s);
        assert!(!c.contains("system") && !c.contains("eval"), "{c}");
        assert!(c.contains("a();") && c.contains("b()") && c.contains("c();"), "{c}");
    }

    #[test]
    fn handles_non_ascii_and_unterminated_input() {
        assert!(code(Lang::Python, "s = 'été' # café\neval(x)").contains("eval(x)"));
        for s in ["'", "\"\"\"", "/*", "`", "'\\", "/[", "<?", "?>", "<<<EOF\n", "<<<"] {
            for lang in [Lang::Python, Lang::Js, Lang::Php, Lang::C, Lang::Go] {
                code(lang, s);
            }
        }
    }

    #[test]
    fn splits_arguments_at_top_level_only() {
        let src = Source::new(Lang::Python, "f(a, g(b, c), 'x, y', [1, 2])".into());
        let args: Vec<_> = src.arguments(2).into_iter().map(|r| src.text[r].trim().to_string()).collect();
        assert_eq!(args, ["a", "g(b, c)", "'x, y'", "[1, 2]"]);
        assert!(Source::new(Lang::Python, "f(a, (b".into()).arguments(2).is_empty());
    }

    #[test]
    fn statements_span_brackets_and_operators() {
        let src = Source::new(Lang::Js, "q = 'a' +\n  b\nnext()".into());
        assert_eq!(&src.text[src.statement(3)], " 'a' +\n  b");
        assert_eq!(src.line(src.raw.find("next").unwrap()), 3);
    }
}
