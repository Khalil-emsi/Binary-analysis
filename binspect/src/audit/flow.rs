//! Where does a value come from?
//!
//! `os.system("ls")` is fine, `os.system(cmd)` may not be. This module
//! follows variables backwards through the assignments of the same file and
//! grades an expression from "constant" to "contains user input".
//!
//! It is deliberately small: one file at a time, nearest earlier assignment
//! wins, no calls followed into other functions. That catches the common
//! shapes and keeps every result explainable.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

use super::source::{Lang, Source};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    /// Only literals: cannot be influenced from outside.
    Constant,
    /// A variable whose content is not known from this file.
    Variable,
    /// Reads an HTTP request, command line or prompt.
    UserInput,
}

#[derive(Debug, Clone)]
pub struct Value {
    pub origin: Origin,
    /// Built by joining text with a variable, e.g. `"... " + name`.
    pub composed: bool,
    /// The expression plus every assignment followed to understand it.
    pub text: String,
}

const MAX_DEPTH: usize = 20;
/// Enough of the followed assignments to recognise a query in them.
const MAX_FOLLOWED: usize = 4000;

static USER_INPUT: LazyLock<Vec<(Lang, Regex)>> = LazyLock::new(|| {
    [
        (Lang::Python, r"\brequest\.(?:args|form|values|json|data|cookies|headers|files|GET|POST|get_json|query_params|path_params|body|url|path|full_path|query_string|referrer|view_args)\b|\bsys\.argv\b|\binput\s*\("),
        (Lang::Js, r"\b(?:req|request|ctx|ctx\.request)\.(?:query|body|params|headers|cookies|param)\b|\blocation\.(?:hash|search|href)\b|\bprocess\.argv\b|\bdocument\.(?:cookie|referrer)\b"),
        (Lang::Php, r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b"),
        (Lang::Java, r"\.(?:getParameter|getHeader|getQueryString|getCookies|getParameterValues|getParameterMap|getParameterNames|getHeaders|getHeaderNames|getInputStream)\s*\("),
        (Lang::C, r"\bargv\b|\bgetenv\s*\("),
        (Lang::Go, r"\br(?:eq)?\.(?:URL|Form|FormValue|PostFormValue|PostForm|Header|Body|PathValue)\b|\bos\.Args\b|\bc\.(?:Query|Param|PostForm|DefaultQuery)\s*\("),
    ]
    .into_iter()
    .map(|(l, r)| (l, Regex::new(r).unwrap()))
    .collect()
});

/// Conversions after which the value can only be a number.
static TO_NUMBER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"\b(?:int|float|len|parseInt|parseFloat|Number|intval|floatval|atoi|atol|strtol|strconv\.Atoi|Integer\.parseInt|Long\.parseLong|count)\s*\(").unwrap()
});

static NAME: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"[A-Za-z_$][\w$]*(?:\s*(?:\??\.|->|::)\s*[A-Za-z_$][\w$]*)*").unwrap());

/// Keywords, literals and type names: never variables.
const KEYWORDS: &[&str] = &[
    "True",
    "False",
    "None",
    "true",
    "false",
    "null",
    "nil",
    "undefined",
    "and",
    "or",
    "not",
    "in",
    "is",
    "if",
    "else",
    "for",
    "lambda",
    "await",
    "async",
    "new",
    "return",
    "typeof",
    "function",
    "const",
    "let",
    "var",
    "char",
    "int",
    "void",
    "sizeof",
    "unsigned",
];

/// Standard modules and classes. Only skipped in `module.function(...)`:
/// `path` or `text` on its own is an ordinary variable.
const MODULES: &[&str] = &[
    "os", "path", "sys", "json", "re", "fmt", "strings", "filepath", "String", "Object", "Array", "Math",
    "JSON",
];

/// Traces values in one file for one set of sanitizers, remembering the
/// variables it has already graded.
pub struct Tracer<'a> {
    src: &'a Source,
    /// Calls that make a value safe for the rule at hand (`shlex.quote(` for
    /// shell commands, ...).
    sanitizers: Option<&'a Regex>,
    /// Graded assignments, by the offset of their right-hand side.
    graded: RefCell<HashMap<usize, Value>>,
}

impl<'a> Tracer<'a> {
    pub fn new(src: &'a Source, sanitizers: Option<&'a Regex>) -> Self {
        Tracer { src, sanitizers, graded: RefCell::default() }
    }

    /// Grade the expression at `range`.
    pub fn trace(&self, range: Range<usize>) -> Value {
        self.grade(range, 0)
    }

    fn variable(&self, name: &str, before: usize, depth: usize) -> Value {
        let unknown = Value { origin: Origin::Variable, composed: false, text: String::new() };
        let Some(start) = self.src.assignments().before(name, before) else {
            return unknown;
        };
        if let Some(value) = self.graded.borrow().get(&start) {
            return value.clone();
        }
        if depth >= MAX_DEPTH {
            return unknown;
        }
        // Always further up the file, so `a = a + 1` cannot loop.
        let value = self.grade(self.src.statement(start), depth + 1);
        self.graded.borrow_mut().insert(start, value.clone());
        value
    }

    fn grade(&self, range: Range<usize>, depth: usize) -> Value {
        let (src, sanitizers) = (self.src, self.sanitizers);
        let mut code = src.code[range.clone()].to_string();
        let mut text = src.text[range.clone()].to_string();
        for regex in sanitizers.into_iter().chain([&*TO_NUMBER]) {
            blank_calls(&mut code, &mut text, regex);
        }

        let mut interpolated = interpolations(src.lang, &text, &code);
        for piece in &mut interpolated {
            for regex in sanitizers.into_iter().chain([&*TO_NUMBER]) {
                let mut copy = piece.clone();
                blank_calls(piece, &mut copy, regex);
            }
        }
        interpolated.retain(|p| !p.trim().is_empty());
        // Search code only, so the *word* "request.args" in a message is ignored,
        // but include what is interpolated into strings.
        let searchable = format!("{code}\n{}", interpolated.join("\n"));
        let reads_input = USER_INPUT.iter().any(|(l, r)| *l == src.lang && r.is_match(&searchable));

        let mut origin = if reads_input { Origin::UserInput } else { Origin::Constant };
        let mut followed = String::new();
        let mut parts_composed = false;

        let mut names = variables(src.lang, &code);
        for piece in &interpolated {
            names.extend(variables(src.lang, piece));
        }
        names.sort();
        names.dedup();

        let single = names.len() == 1 && code.trim() == names[0];
        for name in &names {
            let value = self.variable(name, range.start, depth);
            origin = origin.max(value.origin);
            // `execute(query)`: what matters is how `query` was built.
            parts_composed |= value.composed;
            if followed.len() < MAX_FOLLOWED {
                followed.push('\n');
                followed.push_str(&value.text);
            }
        }

        let joins = !interpolated.is_empty() || (!single && has_join(src.lang, &code));
        Value {
            origin,
            composed: origin != Origin::Constant && (joins || parts_composed),
            text: format!("{}{followed}", &src.text[range]),
        }
    }
}

/// Replace `sanitize(...)` calls with spaces: what is inside no longer matters.
fn blank_calls(code: &mut String, text: &mut String, call: &Regex) {
    let mut from = 0;
    while let Some(m) = call.find_at(code, from).map(|m| m.range()) {
        let mut depth = 0usize;
        let end = code[m.end - 1..]
            .bytes()
            .position(|b| {
                match b {
                    b'(' => depth += 1,
                    b')' => depth -= 1,
                    _ => {}
                }
                depth == 0
            })
            .map_or(code.len(), |p| m.end + p);
        // `code` has the string contents blanked, `text` may hold non-ASCII
        // characters there, so build the replacement by byte length.
        let spaces = " ".repeat(end - m.start);
        code.replace_range(m.start..end, &spaces);
        text.replace_range(m.start..end, &spaces);
        from = end;
    }
}

/// Expressions embedded in string literals: `f"{x}"`, `` `${x}` ``, `"$x"`.
fn interpolations(lang: Lang, text: &str, code: &str) -> Vec<String> {
    static PY: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{([^{}]+)\}").unwrap());
    static PY_PREFIX: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"(?i)(?:^|[^\w])(?:f|rf|fr)["']"#).unwrap());
    static JS: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\$\{([^}]*)\}").unwrap());
    static PHP: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\{?(\$[A-Za-z_]\w*(?:\[[^\]]*\]|->\w+)?)\}?").unwrap());

    let (regex, active) = match lang {
        Lang::Python => (&*PY, PY_PREFIX.is_match(code)),
        Lang::Js => (&*JS, code.contains('`')),
        Lang::Php => (&*PHP, code.contains('"')),
        _ => return Vec::new(),
    };
    if !active {
        return Vec::new();
    }
    regex
        .captures_iter(text)
        .filter_map(|c| c.get(1))
        // Only what sits inside a string: there the code copy is blank.
        .filter(|m| code.get(m.range()).is_some_and(|c| c.trim().is_empty()))
        .map(|m| m.as_str().to_string())
        .collect()
}

fn has_join(lang: Lang, code: &str) -> bool {
    static PERCENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"["']\s*%\s*[\w(]"#).unwrap());
    static DOT: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"["')\w\]]\s*\.\s*["'$]|["']\s*\.\s*\w"#).unwrap());
    match lang {
        Lang::Python => code.contains('+') || code.contains(".format(") || PERCENT.is_match(code),
        Lang::Php => DOT.is_match(code) || code.contains("sprintf("),
        Lang::Go => code.contains('+') || code.contains("Sprintf("),
        Lang::Java => code.contains('+') || code.contains("String.format(") || code.contains(".concat("),
        Lang::Js => code.contains('+') || code.contains(".concat("),
        Lang::C => false,
    }
}

/// Variable names used in an expression, with string contents already blank.
fn variables(lang: Lang, code: &str) -> Vec<String> {
    let mut out = Vec::new();
    for m in NAME.find_iter(code) {
        let before = code[..m.start()].trim_end();
        let after = code[m.end()..].trim_start();
        // A method on a literal ("..".format) or a numeric suffix (0x1F).
        if (before.ends_with('.') && lang != Lang::Php)
            || before.ends_with(|c: char| c.is_ascii_digit()) && before.len() == m.start()
        {
            continue;
        }
        // Keyword argument: shell=True
        if lang == Lang::Python && after.starts_with('=') && !after.starts_with("==") {
            continue;
        }
        // String prefix: f"..." in Python, L"..." in C
        if code[m.end()..].starts_with(['"', '\'']) {
            continue;
        }
        let mut name: String = m.as_str().split_whitespace().collect();
        let is_call = after.starts_with('(');
        if is_call {
            // For a call, the receiver is the variable: query.strip()
            let Some((receiver, _)) = name.rsplit_once(['.', '>', ':']) else {
                // `get_cmd()` returns something unknown; `text("...")` is
                // judged by its arguments, which are visited separately.
                if after[1..].trim_start().starts_with(')') {
                    out.push(name);
                }
                continue;
            };
            name = receiver.trim_end_matches(['-', ':', '?']).to_string();
        }
        let root = name.split(['.', '-', ':', '?']).next().unwrap_or(&name);
        // By convention ALL_CAPS names are constants.
        let is_constant = name.len() > 1
            && !name.starts_with('$')
            && name.rsplit(['.', ':']).next().is_some_and(|last| {
                last.chars().any(|c| c.is_ascii_uppercase()) && !last.chars().any(|c| c.is_ascii_lowercase())
            });
        // C's portable format macros: PRIu64, PRIx32, ...
        let is_format_macro = lang == Lang::C && (name.starts_with("PRI") || name.starts_with("SCN"));
        if !name.is_empty()
            && !is_constant
            && !is_format_macro
            && !KEYWORDS.contains(&root)
            && !(is_call && MODULES.contains(&root))
        {
            out.push(name);
        }
    }
    out
}

/// Where every variable of a file is assigned. Built once per file: looking
/// each name up in the text again would make large files very slow.
#[derive(Default)]
pub struct Assignments(HashMap<String, Vec<usize>>);

impl Assignments {
    pub fn index(code: &str) -> Self {
        const VAR: &str = r"[A-Za-z_$][\w$]*(?:(?:\.|->|::)[A-Za-z_$][\w$]*)*";
        static PLAIN: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(&format!(r"({VAR})\s*(?::=|\+=|\.=|=)")).unwrap());
        // name: Type = value
        static TYPED: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(&format!(r"(?m)(?:^[ \t]*|\b(?:let|const|var)\s+)({VAR})\s*:\s*[\w\[\]., |<>]+?\s*="))
                .unwrap()
        });
        // const { a, b } = value
        static OBJECT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\{([^{}=;]*)\}\s*=").unwrap());
        // a, err := value
        static TUPLE: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(\w+(?:\s*,\s*\w+)+)\s*:?=").unwrap());

        let mut out: HashMap<String, Vec<usize>> = HashMap::new();
        for regex in [&*PLAIN, &*TYPED, &*OBJECT, &*TUPLE] {
            for c in regex.captures_iter(code) {
                let (Some(whole), Some(names)) = (c.get(0), c.get(1)) else { continue };
                // Comparison (==), arrow (=>) or pattern match (=~).
                if code[whole.end()..].starts_with(['=', '>', '~']) {
                    continue;
                }
                for name in names.as_str().split([',', ' ', ':', '\n', '\r', '\t']) {
                    if !name.is_empty() {
                        out.entry(name.to_string()).or_default().push(whole.end());
                    }
                }
            }
        }
        for places in out.values_mut() {
            places.sort_unstable();
        }
        Assignments(out)
    }

    /// Start of the value most recently assigned to `name` before `offset`.
    fn before(&self, name: &str, offset: usize) -> Option<usize> {
        let places = self.0.get(name)?;
        let count = places.partition_point(|p| *p < offset);
        places[..count].last().copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Origin::*;

    /// Grade the argument of `sink(...)`.
    fn grade_sink(lang: Lang, code: &str) -> (Origin, bool) {
        let src = Source::new(lang, code.to_string());
        let open = src.code.find("sink(").unwrap() + 5;
        let arg = src.arguments(open).remove(0);
        let v = Tracer::new(&src, None).trace(arg);
        (v.origin, v.composed)
    }

    #[test]
    fn grades_python() {
        for (code, expected) in [
            ("sink('ls')", (Constant, false)),
            ("sink('a' + 'b')", (Constant, false)),
            ("cmd = 'ls'\nsink(cmd)", (Constant, false)),
            ("sink(BASE_CMD + 'x')", (Constant, false)),
            ("sink(cmd)", (Variable, false)),
            ("sink('ls ' + d)", (Variable, true)),
            ("sink('ls %s' % d)", (Variable, true)),
            ("sink('ls {}'.format(d))", (Variable, true)),
            ("sink(f'ls {d}')", (Variable, true)),
            ("sink('ls {d}')", (Constant, false)),
            ("sink(f'n {int(d)}')", (Constant, false)),
            ("sink(request.args['q'])", (UserInput, false)),
            ("q = request.args.get('q')\nc = 'ls ' + q\nsink(c)", (UserInput, true)),
            ("sink('request.args')", (Constant, false)),
            ("q = request.args['q']\nq = 'safe'\nsink(q)", (Constant, false)),
            ("sink(text('select 1'))", (Constant, false)),
            ("sink(get_command())", (Variable, false)),
            ("t = '''\n%s\n''' % request.url\nsink(t)", (UserInput, true)),
        ] {
            assert_eq!(grade_sink(Lang::Python, code), expected, "{code}");
        }
    }

    #[test]
    fn grades_other_languages() {
        for (lang, code, expected) in [
            (Lang::Js, "const { id } = req.params;\nsink(`x ${id}`)", (UserInput, true)),
            (Lang::Js, "sink(`x ${1}`)", (Constant, false)),
            (Lang::Js, "const a = req.query.a;\nsink('b ' + a)", (UserInput, true)),
            (Lang::Php, "$id = $_GET['id'];\nsink(\"x $id\");", (UserInput, true)),
            (Lang::Php, "sink('x ' . $_POST['a']);", (UserInput, true)),
            (Lang::Php, "sink('x $id');", (Constant, false)),
            (Lang::Php, "$t = $_REQUEST['ip'];\nsink('ping ' . $t);", (UserInput, true)),
            (Lang::Php, "sink('ping ' . $t);", (Variable, true)),
            (Lang::Java, "String q = \"a\" + request.getParameter(\"x\");\nsink(q);", (UserInput, true)),
            (Lang::Go, "id := r.URL.Query().Get(\"id\")\nsink(fmt.Sprintf(\"%s\", id))", (UserInput, true)),
            (Lang::Go, "a, err := os.Args[1], 0\nsink(a)", (UserInput, false)),
            (Lang::C, "sink(argv[1]);", (UserInput, false)),
            (Lang::C, "sink(\"%s\");", (Constant, false)),
            (Lang::C, "sink(\"%\" PRIu64 \" ms\");", (Constant, false)),
        ] {
            assert_eq!(grade_sink(lang, code), expected, "{code}");
        }
    }

    #[test]
    fn self_reference_terminates() {
        assert_eq!(grade_sink(Lang::Python, "a = a + b\nb = a\nsink(a)").0, Variable);
    }
}
