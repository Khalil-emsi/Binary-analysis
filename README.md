# binspect

A blue-team command-line tool, written in Rust, that answers two questions:

- **Is this file suspicious, and how do I detect it elsewhere?** It triages Windows (PE) and Linux (ELF) programs without running them, maps what it finds to MITRE ATT&CK, and drafts YARA and Sigma rules.
- **Is this code vulnerable?** It scans Python, JavaScript/TypeScript, PHP, Java, C/C++ and Go for security flaws, leaked secrets and dependencies with known CVEs.

It started as an internship project at EMSI Rabat. Everything runs offline, except the CVE lookup when you ask for it.

## From suspicious file to detection rule

`testbed/bin/dropper` is a harmless program built to look like malware. Its server address is encrypted, so an ordinary strings scan misses it:

```
$ binspect report testbed/bin/dropper --out rules/

  Priority  HIGH   score 100/100, 6 findings

FINDINGS
  HIGH     Text hidden with XOR  T1027.013 Encrypted/Encoded File
           0x002120  xor 0x2a: http://198.51.100.24/stage2.bin
  MEDIUM   Registry autorun key  T1547.001 Registry Run Keys / Startup Folder
           0x0020a8  SOFTWARE\Microsoft\Windows\CurrentVersion\Run
  ...
INDICATORS (defanged)
  url       hxxp://198[.]51[.]100[.]24/stage2.bin  hidden: xor 0x2a
  mutex     Global\svc_update_2f8a
```

`--out` writes four kinds of file:

| File | Use |
|---|---|
| `.yar` | YARA rule that finds the file, and variants of it, on disk |
| `.sigma.yml` | Sigma rules that find its behaviour in SIEM logs |
| `.json` | Full report for scripts and SIEM ingestion |
| `attack-layer.json` | Layer for the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) |

Add `--clean <folder>` with known-good programs, and any string also found there is left out of the YARA rule. Rules are drafts: review them before deploying.

Give it a folder to rank many files by urgency. Run `binspect <files>` for the interactive viewer (hex, strings, sections, symbols, disassembly, imports, findings).

## Scanning code

```
$ binspect scan my-project --online --sarif results.sarif --fail-on high

HIGH     SQL injection  CWE-89
         app.py:28  py-sql-injection, high confidence
         > return str(db.execute(query).fetchall())
         fix: Use a parameterised query and pass the values separately.
```

Here `query` was built two lines earlier from a request parameter. The scanner follows variables back to their source, so `db.execute(query)` is reported when user input reaches it and ignored when the query is constant.

- `--online` checks dependencies against [osv.dev](https://osv.dev). It sends package names and versions, nothing else.
- `--sarif` writes the format GitHub code scanning reads.
- `--fail-on` makes a CI job fail: exit code 1 for findings, 2 for errors.
- Secrets are masked in every output.
- A `binspect:ignore` comment silences a reviewed line.

Supported dependency files: `Cargo.lock`, `package-lock.json`, `requirements*.txt` (pinned), `poetry.lock`, `uv.lock`, `go.mod`.

## How well does it work?

Measured in December 2026.

**Binary triage**

| Check | Result |
|---|---|
| 400 random programs and libraries from Windows 11 `System32` | 353 no findings, 37 low, 9 medium, 1 high |
| Import hash, ASLR, DEP, CFG and entropy compared with `pefile` | same answer on 250 of 250 files |
| Generated YARA rules, run with YARA-X on the testbed | match the sample and its stripped copy, never the clean program |
| Generated Sigma rules, run with pySigma on 15 hand-written log events | all 6 attack steps detected, no alert on 7 harmless look-alikes |
| The same rules after the attacker renames a file or changes server | not detected (2 of 2) |
| 600 deliberately corrupted Windows programs | no crash |

There is no detection rate here because it has not been tested on a collection of real malware.

**Code scanning, well-maintained projects** (test folders excluded; most findings here are likely false alarms)

| curl | gin | click | lodash | requests | flask | express | redis |
|---|---|---|---|---|---|---|---|
| 0 | 0 | 0 | 0 | 0 | 3 | 4 | 25 |

**Code scanning, [OWASP Benchmark](https://owasp.org/www-project-benchmark/)** (Java, half real flaws and half decoys)

| Category | Real flaws found | Decoys wrongly flagged |
|---|---|---|
| Weak encryption | 75% | 0% |
| Weak hash | 69% | 0% |
| Command injection | 79% | 76% |
| SQL injection | 61% | 64% |
| Path traversal | 42% | 36% |
| Cross-site scripting | 35% | 23% |

The decoys hide safe values behind dead branches and helper functions. Telling them apart needs analysis across functions, which binspect does not do. The other five categories are not covered.

## Limits

- **Static analysis shows what a program could do, not what it does.** The result is a priority, never a "malware" verdict, and no findings does not mean safe.
- Packed programs hide most evidence. binspect reports the packing but does not unpack.
- XOR detection covers single-byte keys and well-known words such as `http://` or `powershell`.
- Security tools, binspect included, contain the strings they search for and will look suspicious.
- The code scanner looks at one file at a time and does not understand validation such as `if is_valid(x)`. Use it for a fast first pass next to tools like Semgrep or CodeQL, not in place of them.

## Build and test

```
cd binspect
cargo build --release
cargo test
```

`testbed/` holds the practice binaries, with [a guided exercise](binspect/testbed/README.md), a [replay lab](binspect/testbed/lab) that runs the Sigma rules on log events, and `testbed/vulnapp`, a deliberately vulnerable project where each flaw sits next to its safe version. The tests check that every marked flaw is reported and nothing else is.

| Folder | Content |
|---|---|
| `src/binary` | ELF/PE parsing, strings, disassembly, hardening checks |
| `src/triage` | Findings, indicators, ATT&CK mapping, rule generation |
| `src/audit` | Code rules, value tracing, secrets, dependencies, SARIF |
| `rapport/` | Internship report (in French) |
