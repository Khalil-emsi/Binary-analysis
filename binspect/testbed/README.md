# binspect testbed — a triage exercise

Three small ELF binaries built to give binspect something realistic to chew on.
Two imitate the *static appearance* of malware; the third is an ordinary
program included as a control.

**None of them are malicious.** They open no sockets, write no files, execute
nothing, and touch no registry (they are Linux binaries — there is no registry
to touch). Every "action" is a `printf`. All IP addresses come from the
documentation ranges reserved by RFC 5737, which route nowhere. You can run
them safely; the source is in `src/` and is short enough to read in full.

## Contents

| Binary | Imitates | Exercises |
|---|---|---|
| `bin/dropper` | staged dropper with persistence | Refs, Strings, Disasm |
| `bin/beacon` | C2 check-in with retry logic | Refs, Disasm, Symbols |
| `bin/control` | ordinary text-statistics utility | baseline for comparison |

## Running the exercise

Open all three at once and switch between them with the arrow keys:

```
cargo run -- testbed\bin\dropper testbed\bin\beacon testbed\bin\control
```

Work through them in order. The point is to reach a verdict on each using only
the tool — then check yourself against the answers at the bottom.

### 1. dropper

Start in **Refs** (`3`). You should see a Temp path, the Startup folder, and a
`CurrentVersion\Run` registry key, the last two annotated as persistence. That
is already enough to say what this program wants: to survive a reboot.

Now the part that matters. Go to **Strings** (`2`) and look for a URL. There
isn't one — but the program contacts a host, and running it proves that:

```
[stage2] decoded endpoint: http://198.51.100.24/stage2.bin
```

The URL is XOR-encoded in `.rodata` and assembled at runtime, so a string
scanner cannot see it. Find it the way you would without the source: check
**Symbols** (`5`) for a suspiciously named function — `decode_config` — then go
to **Disasm** (`6`) and read the loop. The XOR is right there in the
instruction stream.

**This is the single most important lesson in the testbed.** A clean Strings
panel is not evidence of innocence. It is often evidence of obfuscation.

### 2. beacon

**Refs** (`3`) is the whole story: two URLs and three hardcoded IPs, all
annotated as possible C2 infrastructure. Note two details:

- The primary URL appears with a count (`x2`) — it is referenced from two
  places in the code, which the panel collapses rather than listing twice.
- `127.0.0.1` is present but **not** annotated. Loopback is in every second
  binary ever compiled; flagging it would be noise. A triage tool that cries
  wolf gets ignored, so binspect deliberately stays quiet about placeholders.

Then open **Disasm** (`6`) and find `jitter_delay`. It is a retry-backoff
calculation — doubling, clamping, and a modulo. Follow a branch with `Enter`
and come back with `Backspace`. Beacon jitter is a real C2 technique used to
avoid regular, detectable traffic patterns.

### 3. control

Now the same passes on an ordinary program. **Refs** shows `/usr/share/dict/words`
and `/etc/locale.conf` — real paths, correctly identified, *not* annotated,
because reading a dictionary file is not suspicious. **Imports** shows plain
libc.

This binary is the reason the other two mean something. Benign software is not
artefact-free: it has paths, imports, and strings too. What separates the
samples is not the presence of artefacts but *which* artefacts, and in what
combination.

## From verdict to detection

Once you have your own verdict, open **Findings** (`8`) and compare. It lists
the same evidence with MITRE ATT&CK techniques, and it decodes the dropper's
hidden URL. Then produce the detection rules:

```
cargo run -- report testbed/bin/dropper --out rules --clean testbed/bin/control
```

Read the YARA rule and ask of each string: would a new version of this malware
still contain it? Would a clean program? Those two questions are most of
detection engineering.

## Do the rules fire?

`lab/` replays 15 log events through the Sigma rules: six attack steps, two
attacks changed to avoid detection, and seven harmless look-alikes. The events
are written by hand in the format Sysmon uses, not recorded from an infection.

```
pip install -r testbed/lab/requirements.txt
cargo run -- report testbed/bin/dropper testbed/bin/beacon --out target/rules
python testbed/lab/run.py target/rules
```

Look at the two `missed` lines. Renaming a file or changing a server is enough
to escape these rules. Try writing a Sigma rule that catches the behaviour
instead, for example any program in a Temp folder that creates an `.exe`.
Save it as `target/rules/mine.sigma.yml` and run the lab again: the script will
report every event where the result changed. Did you add false alarms?

## vulnapp

`vulnapp/` is a deliberately vulnerable project for the code scanner. Never
deploy it. Each flaw is marked `VULNERABLE` with its CWE number:

```
cargo run -- scan testbed/vulnapp
```

## Rebuilding

```
make            # builds all three into bin/
make stripped   # also writes bin/*.stripped
make clean
```

Requires `gcc` and `make` (Linux, WSL, or MSYS2 on Windows). Prebuilt binaries
are committed, so this is only needed if you edit the sources.

The `stripped` target is worth a look on its own: open `bin/beacon` and
`bin/beacon.stripped` side by side and switch between them with `←`/`→`. Same
code, same sections, same strings — but the Symbols panel is empty in the
stripped copy. That is what stripping does, and it is why the Symbols panel is
often empty on real-world samples.

## Answers

<details>
<summary>Expand after forming your own verdict</summary>

**dropper** — persistence (autorun key + Startup folder), a staging path in a
user-writable directory, and a network endpoint deliberately hidden from string
analysis. The obfuscation is the strongest signal: benign software has no
reason to hide a URL from a scanner.

**beacon** — hardcoded C2 infrastructure with a fallback host and randomised
retry timing. Multiple hosts plus jitter implies the author expects hosts to be
taken down and traffic to be watched.

**control** — clean. Artefacts present, none of them meaningful.

**What binspect cannot tell you:** whether any of this code ever *runs*. Static
analysis shows capability, not behaviour. A string that looks like a C2 URL may
be dead data, a decoy, or a test fixture — which, in this case, is exactly what
it is.
</details>
