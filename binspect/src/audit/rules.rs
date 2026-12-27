//! The code rules: which calls are dangerous, and when.

use std::sync::LazyLock;

use regex::Regex;

use super::flow::{Origin, Tracer};
use super::source::{Lang, Source};
use super::{Confidence, Finding};
use crate::severity::Severity::{self, Critical, High, Low, Medium};

/// What must be true of the matched code for the rule to fire.
#[derive(Clone, Copy)]
enum When {
    /// The call is dangerous whatever its arguments.
    Always,
    /// Argument `n` is not a constant.
    Dynamic(usize),
    /// Argument `n` is text joined with a variable (SQL and similar).
    Composed(usize),
    /// Argument `n` contains user input that can be traced in this file.
    Input(usize),
    /// The rest of the statement is not a constant (`x.innerHTML = ...`).
    RestDynamic,
    /// The rest of the statement contains user input (`echo $_GET[...]`).
    RestInput,
}

struct Rule {
    id: &'static str,
    langs: &'static [Lang],
    cwe: &'static str,
    title: &'static str,
    severity: Severity,
    /// Matched against code without comments or string contents. Rules that
    /// look at arguments must end with the opening parenthesis.
    sink: &'static str,
    when: When,
    /// Must appear in the call (or in the traced value, for `Composed`).
    require: &'static str,
    /// Must not appear in the call.
    forbid: &'static str,
    /// Must appear somewhere in the file.
    file: &'static str,
    /// Calls that make the value safe here. Ends with the parenthesis.
    sanitizer: &'static str,
    fix: &'static str,
}

const BASE: Rule = Rule {
    id: "",
    langs: &[],
    cwe: "",
    title: "",
    severity: Medium,
    sink: "",
    when: When::Always,
    require: "",
    forbid: "",
    file: "",
    sanitizer: "",
    fix: "",
};

const PY: &[Lang] = &[Lang::Python];
const JS: &[Lang] = &[Lang::Js];
const PHP: &[Lang] = &[Lang::Php];
const JAVA: &[Lang] = &[Lang::Java];
const C: &[Lang] = &[Lang::C];
const GO: &[Lang] = &[Lang::Go];

const SQL: &str = r"(?i)\b(?:select\b.+\bfrom|insert\s+into|update\b.+\bset|delete\s+from|drop\s+table|create\s+table|alter\s+table|where)\b|\{\s*call\b";
const SQL_FIX: &str = "Use a parameterised query and pass the values separately.";
const SHELL_FIX: &str = "Pass the arguments as a list, without a shell.";
const HASH_FIX: &str = "Use SHA-256, or a password hash such as Argon2 or bcrypt for passwords.";
const TLS_FIX: &str = "Keep verification on; add your own CA certificate if you need one.";
const PATH_FIX: &str = "Resolve the path and check that it is still inside the allowed folder.";
/// A fixed site (`"https://host/" + x`) or local path (`"/user/" + x`): the
/// variable part cannot change where the request goes.
const FIXED_HOST: &str = r#"^\s*f?["'`]https?://[^/"'`{$]+/"#;
const FIXED_TARGET: &str = r#"^\s*f?["'`](?:https?://[^/"'`{$]+/|/[^/\\"'`{$])"#;
const URL_FIX: &str = "Only allow a fixed list of hosts.";

#[rustfmt::skip]
const RULES: &[Rule] = &[
    // ------------------------------------------------------------- Python
    Rule { id: "py-sql-injection", langs: PY, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"\.(?:execute|executemany|executescript|raw)\s*\(", when: When::Composed(0), require: SQL, fix: SQL_FIX, ..BASE },
    Rule { id: "py-command-injection", langs: PY, cwe: "CWE-78", title: "Command injection", severity: High,
        sink: r"\bos\.(?:system|popen)\s*\(", when: When::Dynamic(0), sanitizer: r"\b(?:shlex\.)?quote\s*\(", fix: SHELL_FIX, ..BASE },
    Rule { id: "py-shell-true", langs: PY, cwe: "CWE-78", title: "Command injection (shell=True)", severity: High,
        sink: r"\bsubprocess\.(?:run|call|Popen|check_output|check_call|getoutput|getstatusoutput)\s*\(", when: When::Dynamic(0),
        require: r"shell\s*=\s*True", sanitizer: r"\b(?:shlex\.)?quote\s*\(", fix: SHELL_FIX, ..BASE },
    Rule { id: "py-code-injection", langs: PY, cwe: "CWE-95", title: "Runs text as code", severity: High,
        sink: r"(?:^|[^\w.])(?:eval|exec)\s*\(", when: When::Dynamic(0), fix: "Use ast.literal_eval for data, or a lookup table for actions.", ..BASE },
    Rule { id: "py-unsafe-deserialization", langs: PY, cwe: "CWE-502", title: "Unsafe deserialization", severity: High,
        sink: r"\b(?:c?[pP]ickle|dill|marshal|jsonpickle|shelve)\.(?:loads?|decode|open)\s*\(", when: When::Dynamic(0),
        fix: "Loading a pickle can run code. Use JSON for data you did not create.", ..BASE },
    Rule { id: "py-unsafe-yaml", langs: PY, cwe: "CWE-502", title: "Unsafe YAML loading", severity: High,
        sink: r"\byaml\.(?:load|load_all|unsafe_load)\s*\(", when: When::Dynamic(0), forbid: r"SafeLoader|CSafeLoader|BaseLoader", fix: "Use yaml.safe_load.", ..BASE },
    Rule { id: "py-template-injection", langs: PY, cwe: "CWE-1336", title: "Server-side template injection", severity: High,
        sink: r"\brender_template_string\s*\(", when: When::Dynamic(0), fix: "Keep the template constant and pass values as variables.", ..BASE },
    Rule { id: "py-path-traversal", langs: PY, cwe: "CWE-22", title: "Path traversal", severity: High,
        sink: r"(?:(?:^|[^\w.])open|\bsend_file|\bos\.remove|\bshutil\.rmtree)\s*\(", when: When::Input(0), sanitizer: r"\b(?:secure_filename|basename)\s*\(", fix: PATH_FIX, ..BASE },
    Rule { id: "py-ssrf", langs: PY, cwe: "CWE-918", title: "Server-side request forgery", severity: High,
        sink: r"\b(?:requests|httpx)\.(?:get|post|put|delete|head|patch)\s*\(|\burlopen\s*\(", when: When::Input(0), forbid: FIXED_HOST, fix: URL_FIX, ..BASE },
    Rule { id: "py-open-redirect", langs: PY, cwe: "CWE-601", title: "Open redirect", severity: Medium,
        sink: r"(?:^|[^\w.])redirect\s*\(", when: When::Input(0), forbid: FIXED_TARGET, sanitizer: r"\burl_for\s*\(", fix: "Only redirect to paths on your own site.", ..BASE },
    Rule { id: "py-tls-verify-off", langs: PY, cwe: "CWE-295", title: "TLS certificate check disabled", severity: High,
        sink: r"\.(?:get|post|put|patch|delete|head|options|request|send|Session|Client|AsyncClient)\s*\(", require: r"\bverify\s*=\s*False\b", fix: TLS_FIX, ..BASE },
    Rule { id: "py-tls-context", langs: PY, cwe: "CWE-295", title: "TLS certificate check disabled", severity: High,
        sink: r"\.verify\s*=\s*False\b|\bssl\._create_unverified_context\b|\bCERT_NONE\b", fix: TLS_FIX, ..BASE },
    Rule { id: "py-jwt-unverified", langs: PY, cwe: "CWE-347", title: "Token signature is not checked", severity: High,
        sink: r"\bjwt\.decode\s*\(", require: r#"\bverify\s*=\s*False\b|["']verify_signature["']\s*:\s*False"#, fix: "Verify the signature; otherwise anyone can forge a token.", ..BASE },
    Rule { id: "py-weak-hash", langs: PY, cwe: "CWE-328", title: "Weak hash", severity: Low,
        sink: r"\bhashlib\.(?:md5|sha1)\s*\(", forbid: r"usedforsecurity\s*=\s*False", fix: HASH_FIX, ..BASE },
    Rule { id: "py-weak-random", langs: PY, cwe: "CWE-338", title: "Predictable random value used as a secret", severity: Medium,
        sink: r"(?i)(?:token|secret|password|passwd|session|nonce|otp|csrf|api_?key|salt)\w*\s*=[^\n]*\brandom\.(?:random|randint|choice|choices|randrange|getrandbits)\s*\(", fix: "Use the secrets module.", ..BASE },
    Rule { id: "py-debug-mode", langs: PY, cwe: "CWE-489", title: "Debug mode left on", severity: Medium,
        sink: r"\.run\s*\([^)\n]*\bdebug\s*=\s*True|^DEBUG\s*=\s*True", fix: "The debugger can run code remotely. Switch it on from the environment only.", ..BASE },
    Rule { id: "py-temp-file", langs: PY, cwe: "CWE-377", title: "Predictable temporary file", severity: Low,
        sink: r"\btempfile\.mktemp\s*\(", fix: "Use tempfile.NamedTemporaryFile or mkstemp.", ..BASE },

    // -------------------------------------------------------- JavaScript
    Rule { id: "js-sql-injection", langs: JS, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"\.(?:query|execute|raw|\$queryRawUnsafe|\$executeRawUnsafe)\s*\(", when: When::Composed(0), require: SQL, fix: SQL_FIX, ..BASE },
    Rule { id: "js-command-injection", langs: JS, cwe: "CWE-78", title: "Command injection", severity: High,
        sink: r"(?:^|[^\w.$]|\b(?:child_process|cp|childProcess)\.)exec(?:Sync)?\s*\(", when: When::Dynamic(0), file: r"child_process", fix: "Use execFile or spawn with an argument list.", ..BASE },
    Rule { id: "js-code-injection", langs: JS, cwe: "CWE-95", title: "Runs text as code", severity: High,
        sink: r"(?:^|[^\w.$])(?:eval|new\s+Function)\s*\(", when: When::Dynamic(0), fix: "Use JSON.parse for data, or a lookup table for actions.", ..BASE },
    Rule { id: "js-xss", langs: JS, cwe: "CWE-79", title: "Cross-site scripting", severity: Medium,
        sink: r"\.(?:innerHTML|outerHTML)\s*\+?=", when: When::RestDynamic, sanitizer: r"(?i)\b(?:DOMPurify\.sanitize|sanitize\w*|escape\w*|encodeURIComponent)\s*\(", fix: "Use textContent, or sanitise the HTML first.", ..BASE },
    Rule { id: "js-document-write", langs: JS, cwe: "CWE-79", title: "Cross-site scripting", severity: Medium,
        sink: r"\bdocument\.write(?:ln)?\s*\(", when: When::Dynamic(0), sanitizer: r"(?i)\b(?:DOMPurify\.sanitize|sanitize\w*|escape\w*|encodeURIComponent)\s*\(", fix: "Create elements and set textContent.", ..BASE },
    Rule { id: "js-reflected-xss", langs: JS, cwe: "CWE-79", title: "User input sent back as HTML", severity: High,
        sink: r"\bres\.(?:send|write|end)\s*\(", when: When::Input(0), sanitizer: r"(?i)\b(?:sanitize\w*|escape\w*|encodeURIComponent|JSON\.stringify)\s*\(", fix: "Render with a template engine that escapes, or use res.json.", ..BASE },
    Rule { id: "js-path-traversal", langs: JS, cwe: "CWE-22", title: "Path traversal", severity: High,
        sink: r"\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|unlinkSync|sendFile)\s*\(", when: When::Input(0), sanitizer: r"\bbasename\s*\(", fix: PATH_FIX, ..BASE },
    Rule { id: "js-ssrf", langs: JS, cwe: "CWE-918", title: "Server-side request forgery", severity: High,
        sink: r"(?:(?:^|[^\w.$])(?:fetch|axios|got)|\baxios\.(?:get|post|put|delete))\s*\(", when: When::Input(0), forbid: FIXED_HOST, file: r"\breq(?:uest)?\.(?:query|body|params)", fix: URL_FIX, ..BASE },
    Rule { id: "js-open-redirect", langs: JS, cwe: "CWE-601", title: "Open redirect", severity: Medium,
        sink: r"\bres\.redirect\s*\(", when: When::Input(0), forbid: FIXED_TARGET, fix: "Only redirect to paths on your own site.", ..BASE },
    Rule { id: "js-tls-verify-off", langs: JS, cwe: "CWE-295", title: "TLS certificate check disabled", severity: High,
        sink: r"\brejectUnauthorized\s*:\s*false\b|\bNODE_TLS_REJECT_UNAUTHORIZED\b[^=\n]*=", fix: TLS_FIX, ..BASE },
    Rule { id: "js-weak-hash", langs: JS, cwe: "CWE-328", title: "Weak hash", severity: Low,
        sink: r"\bcreateHash\s*\(", require: r#"(?i)["'`](?:md5|sha1)["'`]"#, fix: HASH_FIX, ..BASE },
    Rule { id: "js-weak-random", langs: JS, cwe: "CWE-338", title: "Predictable random value used as a secret", severity: Medium,
        sink: r"(?i)(?:token|secret|password|passwd|session|nonce|otp|csrf|api_?key|salt)\w*\s*[:=][^;\n]*\bMath\.random\s*\(", fix: "Use crypto.randomBytes or crypto.randomUUID.", ..BASE },

    Rule { id: "js-unsafe-deserialization", langs: JS, cwe: "CWE-502", title: "Unsafe deserialization", severity: High,
        sink: r"\bunserialize\s*\(", when: When::Dynamic(0), file: r"node-serialize|serialize-javascript", fix: "Use JSON.parse.", ..BASE },
    Rule { id: "js-xxe", langs: JS, cwe: "CWE-611", title: "XML external entities enabled", severity: High,
        sink: r"\bnoent\s*:\s*true\b", fix: "Leave entity expansion off when parsing XML from outside.", ..BASE },

    // --------------------------------------------------------------- PHP
    Rule { id: "php-sql-injection", langs: PHP, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"->(?:query|exec|multi_query|prepare)\s*\(", when: When::Composed(0), require: SQL, fix: SQL_FIX, ..BASE },
    Rule { id: "php-sql-injection-mysqli", langs: PHP, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"\b(?:mysqli_query|mysqli_multi_query|pg_query)\s*\(", when: When::Composed(1), require: SQL, sanitizer: r"\b(?:mysqli_real_escape_string|pg_escape_literal)\s*\(", fix: SQL_FIX, ..BASE },
    Rule { id: "php-command-injection", langs: PHP, cwe: "CWE-78", title: "Command injection", severity: High,
        sink: r"(?:^|[^\w>:$])(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(", when: When::Dynamic(0), sanitizer: r"\bescapeshell(?:arg|cmd)\s*\(", fix: "Wrap every argument in escapeshellarg.", ..BASE },
    Rule { id: "php-code-injection", langs: PHP, cwe: "CWE-95", title: "Runs text as code", severity: High,
        sink: r"(?:^|[^\w>:$])(?:eval|assert)\s*\(", when: When::Dynamic(0), fix: "Replace with explicit logic.", ..BASE },
    Rule { id: "php-unsafe-deserialization", langs: PHP, cwe: "CWE-502", title: "Unsafe deserialization", severity: High,
        sink: r"(?:^|[^\w>:$])unserialize\s*\(", when: When::Dynamic(0), forbid: r"allowed_classes", fix: "Use json_decode.", ..BASE },
    Rule { id: "php-file-inclusion", langs: PHP, cwe: "CWE-98", title: "File inclusion", severity: High,
        sink: r"\b(?:include|require)(?:_once)?\b", when: When::RestInput, sanitizer: r"\bbasename\s*\(", fix: "Choose the file from a fixed list.", ..BASE },
    Rule { id: "php-xss", langs: PHP, cwe: "CWE-79", title: "Cross-site scripting", severity: High,
        sink: r"\b(?:echo|print)\b|<\?=", when: When::RestInput, sanitizer: r"\b(?:htmlspecialchars|htmlentities|strip_tags|json_encode|urlencode)\s*\(", fix: "Escape the value with htmlspecialchars.", ..BASE },
    Rule { id: "php-html-from-input", langs: PHP, cwe: "CWE-79", title: "User input placed in HTML", severity: Medium,
        sink: r"\$\w+\s*\.?=", when: When::RestInput, require: r#"^\s*["'][^"']*</?[a-zA-Z]"#, sanitizer: r"\b(?:htmlspecialchars|htmlentities|strip_tags|json_encode|urlencode)\s*\(", fix: "Escape the value with htmlspecialchars.", ..BASE },
    Rule { id: "php-open-redirect", langs: PHP, cwe: "CWE-601", title: "Open redirect", severity: Medium,
        sink: r"(?:^|[^\w>:$])header\s*\(", when: When::Input(0), require: r#"(?i)["']\s*location:\s*["'$]"#, fix: "Only redirect to paths on your own site.", ..BASE },
    Rule { id: "php-weak-hash", langs: PHP, cwe: "CWE-328", title: "Weak hash", severity: Low,
        sink: r"(?:^|[^\w>:$])(?:md5|sha1)\s*\(", fix: "Use password_hash for passwords, hash('sha256', ...) otherwise.", ..BASE },

    // -------------------------------------------------------------- Java
    Rule { id: "java-sql-injection", langs: JAVA, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"\.(?:executeQuery|executeUpdate|execute|prepareStatement|prepareCall|addBatch|createQuery|createNativeQuery)\s*\(", when: When::Composed(0), require: SQL, fix: "Use PreparedStatement with ? placeholders.", ..BASE },
    Rule { id: "java-command-injection", langs: JAVA, cwe: "CWE-78", title: "Command injection", severity: High,
        sink: r"\.exec\s*\(", when: When::Dynamic(0), file: r"\bgetRuntime\b", fix: "Use ProcessBuilder with a fixed program and validated arguments.", ..BASE },
    Rule { id: "java-process-builder", langs: JAVA, cwe: "CWE-78", title: "Command built from user input", severity: High,
        sink: r"\bnew\s+(?:java\.lang\.)?ProcessBuilder\s*\(", when: When::Input(0), fix: "Use a fixed program and validate every argument.", ..BASE },
    Rule { id: "java-path-traversal", langs: JAVA, cwe: "CWE-22", title: "Path traversal", severity: High,
        sink: r"\bnew\s+(?:java\.io\.)?File(?:InputStream|OutputStream|Reader|Writer)?\s*\(|\bPaths\.get\s*\(", when: When::Input(0), fix: PATH_FIX, ..BASE },
    Rule { id: "java-xss", langs: JAVA, cwe: "CWE-79", title: "User input sent back as HTML", severity: High,
        sink: r"\.getWriter\s*\(\s*\)\s*\.(?:print|println|write|append|format|printf)\s*\(", when: When::Input(0), sanitizer: r"(?i)\b(?:[\w.]*(?:escape|encode)\w*)\s*\(", fix: "Encode the value for HTML before writing it.", ..BASE },
    Rule { id: "java-unsafe-deserialization", langs: JAVA, cwe: "CWE-502", title: "Unsafe deserialization", severity: Medium,
        sink: r"\bnew\s+ObjectInputStream\s*\(", fix: "Set an ObjectInputFilter, or use JSON.", ..BASE },
    Rule { id: "java-weak-hash", langs: JAVA, cwe: "CWE-328", title: "Weak hash", severity: Low,
        sink: r"\bMessageDigest\.getInstance\s*\(", require: r#"(?i)"(?:md5|sha-?1)""#, fix: HASH_FIX, ..BASE },
    Rule { id: "java-weak-cipher", langs: JAVA, cwe: "CWE-327", title: "Weak encryption", severity: Medium,
        sink: r"\bCipher\.getInstance\s*\(", require: r#"(?i)"(?:des|desede|rc4|rc2|blowfish|aes"|[^"]*/ecb/)"#, fix: "Use AES/GCM/NoPadding.", ..BASE },

    // ------------------------------------------------------------- C/C++
    Rule { id: "c-gets", langs: C, cwe: "CWE-242", title: "gets() cannot be used safely", severity: Critical,
        sink: r"(?:^|[^\w.>:])gets\s*\(", fix: "Use fgets with the buffer size.", ..BASE },
    Rule { id: "c-buffer-overflow", langs: C, cwe: "CWE-120", title: "Copy without a size check", severity: High,
        sink: r"(?:^|[^\w.>:])(?:strcpy|strcat|stpcpy)\s*\(", when: When::Dynamic(1), fix: "Use snprintf or strlcpy with the size of the destination.", ..BASE },
    Rule { id: "c-sprintf-overflow", langs: C, cwe: "CWE-120", title: "sprintf without a size limit", severity: Medium,
        sink: r"(?:^|[^\w.>:])v?sprintf\s*\(", require: r"%[-+ #0-9]*s", fix: "Use snprintf with the size of the destination.", ..BASE },
    Rule { id: "c-scanf-overflow", langs: C, cwe: "CWE-120", title: "scanf %s without a width", severity: High,
        sink: r"(?:^|[^\w.>:])[fs]?scanf\s*\(", require: r#""[^"]*%s"#, fix: "Give a maximum width, for example %63s.", ..BASE },
    Rule { id: "c-format-string", langs: C, cwe: "CWE-134", title: "Format string is not constant", severity: High,
        sink: r"(?:^|[^\w.>:])printf\s*\(", when: When::Dynamic(0), fix: "Use printf(\"%s\", value).", ..BASE },
    Rule { id: "c-format-string-file", langs: C, cwe: "CWE-134", title: "Format string is not constant", severity: High,
        sink: r"(?:^|[^\w.>:])(?:fprintf|syslog)\s*\(", when: When::Dynamic(1), fix: "Use a constant format such as \"%s\".", ..BASE },
    Rule { id: "c-command-injection", langs: C, cwe: "CWE-78", title: "Command injection", severity: High,
        sink: r"(?:^|[^\w.>:])(?:system|popen)\s*\(", when: When::Dynamic(0), fix: "Use execve with an argument array.", ..BASE },
    Rule { id: "c-temp-file", langs: C, cwe: "CWE-377", title: "Predictable temporary file", severity: Low,
        sink: r"(?:^|[^\w.>:])(?:mktemp|tmpnam|tempnam)\s*\(", fix: "Use mkstemp.", ..BASE },

    // ---------------------------------------------------------------- Go
    Rule { id: "go-sql-injection", langs: GO, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"\.(?:Query|QueryRow|Exec|Raw)\s*\(", when: When::Composed(0), require: SQL, fix: SQL_FIX, ..BASE },
    Rule { id: "go-sql-injection-context", langs: GO, cwe: "CWE-89", title: "SQL injection", severity: High,
        sink: r"\.(?:QueryContext|QueryRowContext|ExecContext)\s*\(", when: When::Composed(1), require: SQL, fix: SQL_FIX, ..BASE },
    Rule { id: "go-command-injection", langs: GO, cwe: "CWE-78", title: "Command injection", severity: High,
        sink: r"\bexec\.Command\s*\(", when: When::Dynamic(2), require: r#"["'`](?:/bin/)?(?:sh|bash|cmd|cmd\.exe|powershell)["'`]"#, fix: "Call the program directly, without a shell.", ..BASE },
    Rule { id: "go-tls-verify-off", langs: GO, cwe: "CWE-295", title: "TLS certificate check disabled", severity: High,
        sink: r"\bInsecureSkipVerify\s*:\s*true\b", fix: TLS_FIX, ..BASE },
    Rule { id: "go-weak-hash", langs: GO, cwe: "CWE-328", title: "Weak hash", severity: Low,
        sink: r"\b(?:md5|sha1)\.(?:New|Sum)\s*\(", fix: HASH_FIX, ..BASE },
];

struct Compiled {
    rule: &'static Rule,
    sink: Regex,
    require: Option<Regex>,
    forbid: Option<Regex>,
    file: Option<Regex>,
    sanitizer: Option<Regex>,
}

static COMPILED: LazyLock<Vec<Compiled>> = LazyLock::new(|| {
    // `(?s)` lets a requirement span the lines of a multi-line query.
    let optional = |r: &str| (!r.is_empty()).then(|| Regex::new(&format!("(?s){r}")).unwrap());
    RULES
        .iter()
        .map(|rule| Compiled {
            rule,
            sink: Regex::new(&format!("(?m){}", rule.sink)).unwrap(),
            require: optional(rule.require),
            forbid: optional(rule.forbid),
            file: optional(rule.file),
            sanitizer: optional(rule.sanitizer),
        })
        .collect()
});

pub fn check(src: &Source) -> Vec<Finding> {
    let mut out = Vec::new();
    for c in COMPILED.iter().filter(|c| c.rule.langs.contains(&src.lang)) {
        if c.file.as_ref().is_some_and(|f| !f.is_match(&src.text)) {
            continue;
        }
        let tracer = Tracer::new(src, c.sanitizer.as_ref());
        for m in c.sink.find_iter(&src.code) {
            if is_definition(src, m.start(), m.end()) {
                continue;
            }
            let Some(confidence) = evaluate(c, src, &tracer, m.start(), m.end()) else { continue };
            // The sink may start with the character *before* the call.
            let matched = m.as_str();
            let lead = matched.len()
                - matched.trim_start_matches(|ch: char| !ch.is_alphanumeric() && ch != '_').len();
            let line = src.line(m.start() + lead);
            let severity = match confidence {
                // Nothing in this file shows an attacker controls the value.
                Confidence::Low => c.rule.severity.lowered(),
                _ => c.rule.severity,
            };
            out.push(Finding {
                rule: c.rule.id.into(),
                title: c.rule.title.into(),
                severity,
                confidence,
                cwe: Some(c.rule.cwe.into()),
                path: String::new(),
                line,
                snippet: src.line_text(line).trim().to_string(),
                fix: c.rule.fix.into(),
            });
        }
    }
    out
}

/// `def render(...)`, `char *strcpy(char *dst, ...)`: declares the function
/// instead of calling it.
fn is_definition(src: &Source, start: usize, end: usize) -> bool {
    let line = src.code[..end].rfind('\n').map_or(0, |n| n + 1);
    let Some(call) = src.code[line..end].trim_end().strip_suffix('(') else { return false };
    let name = call.trim_end();
    let name_start = name
        .char_indices()
        .rev()
        .find(|(_, c)| !c.is_alphanumeric() && *c != '_')
        .map_or(0, |(i, c)| i + c.len_utf8());
    let before = call[..name_start].trim_end();
    let word = before.rsplit(|c: char| !c.is_alphanumeric() && c != '_').next().unwrap_or("");
    if start < line {
        return false;
    }
    match src.lang {
        // A type or `*` in front of the name. After `*` a call is possible
        // too (`a * f(x)`), but then something other than a type comes first.
        Lang::C => {
            let is_type = !word.is_empty() && !matches!(word, "return" | "else" | "do" | "case");
            let pointer = before.ends_with('*')
                && before
                    .trim_end_matches(['*', ' '])
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == ' ');
            is_type || (pointer && !before.trim_end_matches(['*', ' ']).is_empty())
        }
        _ => matches!(word, "def" | "function" | "func"),
    }
}

/// Decide whether the match is a finding, and how sure we are.
fn evaluate(c: &Compiled, src: &Source, tracer: &Tracer, start: usize, end: usize) -> Option<Confidence> {
    let is_call = src.code[..end].ends_with('(');
    let arguments = if is_call { src.arguments(end) } else { Vec::new() };
    let whole = match (arguments.first(), arguments.last()) {
        (Some(first), Some(last)) => &src.text[first.start..last.end],
        _ => &src.text[start..end],
    };
    if c.forbid.as_ref().is_some_and(|f| f.is_match(whole)) {
        return None;
    }
    let required = |text: &str| c.require.as_ref().is_none_or(|r| r.is_match(text));

    // `x.innerHTML == y` compares, it does not assign.
    if matches!(c.rule.when, When::RestDynamic) && src.code[end..].starts_with('=') {
        return None;
    }

    let (range, min_origin, needs_join) = match c.rule.when {
        When::Always => return required(whole).then_some(Confidence::High),
        When::Dynamic(n) => (arguments.get(n)?.clone(), Origin::Variable, false),
        When::Composed(n) => (arguments.get(n)?.clone(), Origin::Variable, true),
        When::Input(n) => (arguments.get(n)?.clone(), Origin::UserInput, false),
        When::RestDynamic => (src.statement(end), Origin::Variable, false),
        When::RestInput => (src.statement(end), Origin::UserInput, false),
    };

    let value = tracer.trace(range);
    if value.origin < min_origin || (needs_join && !value.composed) {
        return None;
    }
    // For queries the keyword may be in an earlier assignment. Without a call
    // there are no arguments, so the statement itself is what counts.
    if !required(if needs_join || !is_call { &value.text } else { whole }) {
        return None;
    }
    Some(match (value.origin, value.composed) {
        (Origin::UserInput, _) => Confidence::High,
        (_, true) => Confidence::Medium,
        _ => Confidence::Low,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(lang: Lang, code: &str) -> Vec<(String, Confidence)> {
        check(&Source::new(lang, code.to_string())).into_iter().map(|f| (f.rule, f.confidence)).collect()
    }

    /// Each vulnerable snippet must fire exactly the named rule.
    #[test]
    fn vulnerable_code_is_reported() {
        let long_overflow = "char b[8];\nstrcpy(b, argv[1]);";
        for (lang, rule, code) in [
            (Lang::Python, "py-sql-injection", "q = request.args['q']\ncur.execute(f\"SELECT * FROM t WHERE a = '{q}'\")"),
            (Lang::Python, "py-sql-injection", "sql = \"SELECT * FROM t WHERE a = %s\" % name\ncur.execute(sql)"),
            (Lang::Python, "py-command-injection", "os.system('ping ' + host)"),
            (Lang::Python, "py-shell-true", "subprocess.run(f'ls {d}', shell=True)"),
            (Lang::Python, "py-code-injection", "x = eval(input())"),
            (Lang::Python, "py-unsafe-deserialization", "pickle.loads(data)"),
            (Lang::Python, "py-unsafe-yaml", "yaml.load(data)"),
            (Lang::Python, "py-template-injection", "render_template_string('hi ' + name)"),
            (Lang::Python, "py-path-traversal", "open('/data/' + request.args['f'])"),
            (Lang::Python, "py-ssrf", "requests.get(request.form['url'])"),
            (Lang::Python, "py-open-redirect", "return redirect(request.args['next'])"),
            (Lang::Python, "py-tls-verify-off", "requests.get('https://a', verify=False)"),
            (Lang::Python, "py-weak-hash", "hashlib.md5(b)"),
            (Lang::Python, "py-weak-random", "reset_token = str(random.randint(0, 9))"),
            (Lang::Python, "py-debug-mode", "app.run(host='0.0.0.0', debug=True)"),
            (Lang::Python, "py-temp-file", "tempfile.mktemp()"),
            (Lang::Js, "js-sql-injection", "db.query(`SELECT * FROM u WHERE id = ${req.params.id}`)"),
            (Lang::Js, "js-command-injection", "const { exec } = require('child_process');\nexec('ping ' + req.query.h)"),
            (Lang::Python, "py-tls-context", "ctx.verify_mode = ssl.CERT_NONE"),
            (Lang::Python, "py-jwt-unverified", "jwt.decode(t, verify=False)"),
            (Lang::Js, "js-unsafe-deserialization", "const s = require('node-serialize');\ns.unserialize(req.body.x)"),
            (Lang::Js, "js-xxe", "xml.parse(x, { noent: true })"),
            (Lang::Php, "php-command-injection", "$t = $_REQUEST[ 'ip' ];\n$c = shell_exec( 'ping ' . $t );"),
            (Lang::Php, "php-html-from-input", "$html .= '<pre>' . $_GET['n'] . '</pre>';"),
            (Lang::Php, "php-open-redirect", "header (\"location: \" . $_GET['to']);"),
            (Lang::Php, "php-xss", "<p><?= $_GET['n'] ?></p>"),
            (Lang::Js, "js-code-injection", "eval(req.body.code)"),
            (Lang::Js, "js-xss", "el.innerHTML = '<b>' + name;"),
            (Lang::Js, "js-document-write", "document.write(location.hash)"),
            (Lang::Js, "js-reflected-xss", "res.send('<h1>' + req.query.n + '</h1>')"),
            (Lang::Js, "js-path-traversal", "fs.readFile('./f/' + req.query.f, cb)"),
            (Lang::Js, "js-ssrf", "axios.get(req.query.url)"),
            (Lang::Js, "js-open-redirect", "res.redirect(req.query.next)"),
            (Lang::Js, "js-tls-verify-off", "new Agent({ rejectUnauthorized: false })"),
            (Lang::Js, "js-weak-hash", "crypto.createHash('md5')"),
            (Lang::Js, "js-weak-random", "const token = Math.random().toString(36)"),
            (Lang::Php, "php-sql-injection", "$db->query(\"SELECT * FROM u WHERE id = $_GET[id]\");"),
            (Lang::Php, "php-sql-injection-mysqli", "$q = \"SELECT * FROM u WHERE n = '\" . $_POST['n'] . \"'\";\nmysqli_query($c, $q);"),
            (Lang::Php, "php-command-injection", "system('ping ' . $_GET['h']);"),
            (Lang::Php, "php-code-injection", "eval($_POST['c']);"),
            (Lang::Php, "php-unsafe-deserialization", "$o = unserialize($_COOKIE['o']);"),
            (Lang::Php, "php-file-inclusion", "include($_GET['page'] . '.php');"),
            (Lang::Php, "php-xss", "echo 'Hi ' . $_GET['n'];"),
            (Lang::Php, "php-weak-hash", "$h = md5($p);"),
            (Lang::Java, "java-sql-injection", "String q = \"SELECT * FROM u WHERE n='\" + n + \"'\";\nst.executeQuery(q);"),
            (Lang::Java, "java-command-injection", "Runtime.getRuntime().exec(\"ping \" + host);"),
            (Lang::Java, "java-sql-injection", "c.prepareCall(\"{call \" + n + \"}\");"),
            (Lang::Java, "java-command-injection", "Runtime r = Runtime.getRuntime();\nString[] a = {\"sh\", \"-c\", \"echo \" + n};\nr.exec(a);"),
            (Lang::Java, "java-process-builder", "new ProcessBuilder(request.getParameter(\"c\"));"),
            (Lang::Java, "java-path-traversal", "new java.io.File(DIR, \"x\"); new FileInputStream(BASE + request.getParameter(\"f\"));"),
            (Lang::Java, "java-xss", "response.getWriter().println(\"Hi \" + request.getParameter(\"n\"));"),
            (Lang::Java, "java-unsafe-deserialization", "new ObjectInputStream(in);"),
            (Lang::Java, "java-weak-hash", "MessageDigest.getInstance(\"MD5\");"),
            (Lang::Java, "java-weak-cipher", "Cipher.getInstance(\"AES/ECB/PKCS5Padding\");"),
            (Lang::C, "c-gets", "gets(buf);"),
            (Lang::C, "c-buffer-overflow", long_overflow),
            (Lang::C, "c-sprintf-overflow", "sprintf(b, \"hi %s\", n);"),
            (Lang::C, "c-scanf-overflow", "scanf(\"%s\", b);"),
            (Lang::C, "c-format-string", "printf(argv[1]);"),
            (Lang::C, "c-format-string-file", "fprintf(stderr, msg);"),
            (Lang::C, "c-command-injection", "system(cmd);"),
            (Lang::C, "c-temp-file", "mktemp(t);"),
            (Lang::Go, "go-sql-injection", "db.Query(\"SELECT * FROM u WHERE n = '\" + n + \"'\")"),
            (Lang::Go, "go-sql-injection-context", "db.QueryContext(ctx, fmt.Sprintf(\"SELECT * FROM u WHERE n = %s\", n))"),
            (Lang::Go, "go-command-injection", "exec.Command(\"sh\", \"-c\", \"ping \"+h)"),
            (Lang::Go, "go-tls-verify-off", "tls.Config{InsecureSkipVerify: true}"),
            (Lang::Go, "go-weak-hash", "md5.Sum(b)"),
        ] {
            let found: Vec<_> = run(lang, code).into_iter().map(|f| f.0).collect();
            assert_eq!(found, [rule], "{code}");
        }
    }

    /// The safe way of doing the same thing must stay silent.
    #[test]
    fn safe_code_is_not_reported() {
        for (lang, code) in [
            (Lang::Python, "cur.execute('SELECT * FROM t WHERE a = %s', (request.args['q'],))"),
            (Lang::Python, "cur.execute(f'SELECT * FROM t LIMIT {int(request.args[\"n\"])}')"),
            (Lang::Python, "TABLE = 'users'\ncur.execute(f'SELECT * FROM {TABLE}')"),
            (Lang::Python, "os.system('clear')"),
            (Lang::Python, "cmd = 'uptime'\nos.system(cmd)"),
            (Lang::Python, "os.system('ping ' + shlex.quote(host))"),
            (Lang::Python, "subprocess.run(['ping', host])"),
            (Lang::Python, "model.eval()\nre.compile(x)\nast.literal_eval(x)"),
            (Lang::Python, "yaml.load(data, Loader=yaml.SafeLoader)\nyaml.safe_load(data)"),
            (Lang::Python, "open(path)\nopen(secure_filename(request.args['f']))"),
            (Lang::Python, "# eval(x)\nprint('never use eval(x)')"),
            (Lang::Python, "hashlib.md5(b, usedforsecurity=False)\nhashlib.sha256(b)"),
            (Lang::Python, "x = random.randint(0, 9)\ntoken = secrets.token_hex()"),
            (Lang::Js, "db.query('SELECT * FROM u WHERE id = ?', [req.params.id])"),
            (Lang::Js, "const m = /a(b)/.exec(req.query.x); pattern.exec(input)"),
            (Lang::Js, "el.innerHTML = ''; el.innerHTML = DOMPurify.sanitize(x); el.textContent = x"),
            (Lang::Js, "res.send('ok'); res.json({ a: req.query.a })"),
            (Lang::Js, "if (a.innerHTML == b) {}\nconst x = Math.random()"),
            (Lang::Js, "res.redirect('/user/' + req.params.id)\naxios.get('https://api.example.com/u/' + req.query.id)"),
            (Lang::Js, "res.send('viewed ' + views + ' times')"),
            (Lang::Python, "def render_template_string(source, **context):\n    pass"),
            (Lang::C, "char *strcpy(char *dst, const char *src);\nint system(const char *cmd);"),
            (Lang::Php, "$q = 'a' . $_GET['n'];\nheader('X-A: ' . $_GET['b']);"),
            (Lang::Js, "fetch('/api/items')\ncrypto.createHash('sha256')"),
            (Lang::Php, "echo htmlspecialchars($_GET['n']);\n$h = password_hash($p, PASSWORD_DEFAULT);"),
            (Lang::Php, "$s = $db->prepare('SELECT * FROM u WHERE id = ?');\n$s->execute([$_GET['id']]);"),
            (Lang::Php, "system('ls ' . escapeshellarg($_GET['d']));\nrequire 'config.php';"),
            (Lang::Java, "PreparedStatement p = c.prepareStatement(\"SELECT * FROM u WHERE n = ?\");"),
            (Lang::Java, "matcher.exec(x);\nresponse.getWriter().println(Encode.forHtml(escapeHtml(request.getParameter(\"n\"))));"),
            (Lang::Java, "MessageDigest.getInstance(\"SHA-256\");\nCipher.getInstance(\"AES/GCM/NoPadding\");"),
            (Lang::C, "fgets(b, sizeof b, stdin);\nstrcpy(b, \"ok\");\nprintf(\"%s\", x);\nsnprintf(b, 8, \"%s\", x);"),
            (Lang::C, "scanf(\"%63s\", b);\nsprintf(b, \"%d\", n);\nfprintf(stderr, \"x\");"),
            (Lang::Go, "db.Query(\"SELECT * FROM u WHERE n = ?\", n)\nexec.Command(\"ping\", h)"),
        ] {
            let found = run(lang, code);
            assert!(found.is_empty(), "{code}\n{found:?}");
        }
    }

    #[test]
    fn confidence_reflects_what_was_traced() {
        let c = |code| run(Lang::Python, code)[0].1;
        assert_eq!(c("os.system(sys.argv[1])"), Confidence::High);
        assert_eq!(c("os.system('ls ' + d)"), Confidence::Medium);
        assert_eq!(c("os.system(d)"), Confidence::Low);
    }

    #[test]
    fn rule_ids_are_unique() {
        let mut ids: Vec<_> = RULES.iter().map(|r| r.id).collect();
        ids.sort();
        ids.dedup();
        assert_eq!(ids.len(), RULES.len());
    }
}
