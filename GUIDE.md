# SMB Inspector — guide

A walkthrough of what the tool does, how to run it, and how to tune it. The
tool itself is small, but there's more nuance than the flag list suggests —
this explains the parts worth understanding.

> Only scan networks you are authorised to scan.

---

## Contents

- [The idea](#the-idea)
- [What it looks for](#what-it-looks-for)
- [Quick start](#quick-start)
- [Targets](#targets)
- [Authentication](#authentication)
- [How a scan works, step by step](#how-a-scan-works-step-by-step)
- [Content scanning for credentials](#content-scanning-for-credentials)
- [The dashboard](#the-dashboard)
- [Tuning with rules.toml](#tuning-with-rulestoml)
- [Reading the output](#reading-the-output)
- [Full flag reference](#full-flag-reference)
- [Known limits](#known-limits)

---

## The idea

SMB Inspector connects to Windows/Samba file shares and answers one question:
**what's exposed on here that shouldn't be?** It reports three kinds of finding.

- **Weak permissions** — files and folders whose access list grants rights to
  principals that shouldn't have them (`Everyone`, `Anonymous`, `Domain Users`…).
- **Secrets in file contents** — passwords and keys found *inside* files, by
  reading them and matching credential patterns.
- **Interesting files** — scripts, configs, backups and key material, flagged
  by name and extension for a human to review.

It's useful from both sides of the fence: a pentester mapping what a foothold
can reach, and a defender auditing their own servers before someone else does.

---

## What it looks for

Three independent checks run against every item found during the walk. It
helps to keep them separate in your head, because a file can trip one, two, or
all three.

| Check | Question it answers | Driven by |
|---|---|---|
| **Interesting** | Would a human want to look at this? | filename + extension rules |
| **Weak permission** | Can an untrusted principal access it? | the object's ACL |
| **Secret** | Is there a credential *inside* it? | content regexes (opt-in) |

A file landing in "interesting" but **not** "secrets" does not mean it's
clean — it means no automated rule matched. It might hold credentials in a
format no rule covers. Treat the interesting list as a review queue, not as a
cleared list.

---

## Quick start

```bash
# install (dependencies are hash-pinned)
python3 -m venv .venv && source .venv/bin/activate
pip install --require-hashes --only-binary :all: -r requirements.txt

# scan one host, hunt for secrets, open the dashboard afterwards
python3 smb_inspector.py -i 10.0.0.5 -u audit --hidden --content-scan --serve
```

The dashboard can also be started on its own, any time, against an existing
results database:

```bash
python3 -m Site.run
```

---

## Targets

Pick exactly one of three target forms:

```bash
-i 10.0.0.5              # a single host
-t targets.txt          # a file of hosts, one per line (# comments allowed)
-r 10.0.0.0/24          # a CIDR range — sweeps for SMB first, then scans
```

With `-r`, the tool TCP-probes 445 and 139 on every address and only scans the
ones that answer, so you can point it at a whole subnet without waiting on dead
IPs.

---

## Authentication

```bash
-u audit --hidden       # prompt for the password (keeps it out of shell history)
-u audit -p 'Passw0rd'  # password on the command line (avoid — it's logged)
# (no -u at all)        # anonymous / null session
```

**Anonymous is a real mode.** Omit `-u` and the tool connects with an empty
username and password — a null session. Many hosts refuse it, but some allow
surprising access, and it costs nothing to try first.

Two things about anonymous worth understanding, because they trip people up:

- **Login succeeding ≠ enumeration succeeding.** A server can let you connect
  anonymously but refuse to list its shares (`RestrictAnonymous`, on by default
  on modern Windows). You get an empty share list, which looks identical to a
  host with no shares.
- When that happens, the tool **probes for common share names** instead of
  giving up — see the walk below.

With valid credentials this is all moot: you authenticate, enumeration works,
and you see the real share list.

---

## How a scan works, step by step

1. **Connect** to the host over SMB and authenticate (or null-session).
2. **Enumerate shares.** Administrative shares (`ADMIN$`, `C$`, `IPC$`,
   `PRINT$`, `FAX$`) are skipped.
3. **If enumeration returns nothing, probe.** When the server refuses to list
   shares, the tool tries a list of common names by connecting to each
   directly — `SYSVOL`, `NETLOGON`, `Users`, `Data`, `Backups` and so on. A
   share you can't *list* can often still be *connected to* if you know its
   name. These are tagged `(by name, not enumeration)` in the output so you can
   tell them apart. The list lives in `rules.toml` under `[shares]`.
4. **Walk each share** breadth-first, with a depth limit and excluded
   directories (so it doesn't disappear into `node_modules` or `WinSxS`, or
   loop forever on a junction).
5. **Classify each item.** Name and extension rules decide whether it's
   interesting.
6. **Read ACLs** for directories and name-matched files, and flag any
   allow-rule granting rights to an untrusted principal. *Deny* rules and
   *inherit-only* rules are correctly ignored. (`-A` makes it read every
   file's ACL — thorough but slow.)
7. **Content-scan** small text-like files, if `--content-scan` is on.
8. **Store** everything in SQLite and, with `--serve`, render the dashboard.

You can also skip straight to one share with `-s ShareName`, which bypasses
enumeration entirely — useful for a hidden share (`-s HIDDEN$`) or when you
already know the one you care about.

---

## Content scanning for credentials

Off by default. With `--content-scan`, the tool opens files and regex-matches
their contents for credentials. This is the highest-value feature and the one
with the most nuance.

### What gets opened

**Not everything.** Opening files over SMB is expensive (it's the round trips,
not the bytes), and some files are gigabytes. So there's a gate, decided
entirely from metadata the walk already has — no wasted reads:

- the extension must be in the **readable** set (text, config, scripts, keys),
- the file must be under the **size cap** (2 MB by default, `--max-read-size`
  to change),
- it must not be under an excluded directory.

This is deliberately *separate* from the "interesting" list. A `.bak` or
`.vmdk` is interesting (you'd want to review it) but is **never content-scanned**
— it's a multi-GB binary, and pulling it over the wire is exactly what you
don't want. Those stay in the review queue for you to fetch by hand.

Files are read whole if they're under the cap, streamed in chunks if larger,
with a small overlap between chunks so a secret straddling a boundary isn't
split.

### The two rule tiers

```bash
--content-scan                 # targeted rules only (precise, low noise)
--content-scan --grep-keywords # + generic keyword grep (catches more, noisy)
```

**Targeted rules** (always on with `--content-scan`) look for *structured*
secrets — `cpassword="…"` in a GPP file, a `connectionString`, an AWS key's
distinctive format. They're precise, so near-zero false positives.

**The keyword grep** (`--grep-keywords`, opt-in) catches *freeform* credentials
— any `password`/`token`/`secret` followed by `=` and a value. This finds
things like `password = Welcome123` in a plain text file that the targeted
rules miss entirely. But it also trips on config keys (`ApiEndpoint`) and
cmdlet names, so it roughly doubles the hits and adds noise. Turn it on when
you'd rather over-report than miss something.

A good workflow: run targeted first to triage the high-confidence hits, then
run `--grep-keywords` as a second pass over the interesting files that came
back clean.

### Redaction

Secrets are **always stored redacted** — the rule that matched, the byte
offset, and a masked preview like `Pa55…w0rd (len 12)`. The console output is
masked too. Nothing the tool writes contains a usable credential, so the
results database stays safe to share. If you need an actual value, the finding
names the exact file and offset — go fetch that one file yourself.

---

## The dashboard

A local web page, grouped by share, served by Flask. It has no authentication
and binds to `127.0.0.1` by default — because it displays discovered secrets,
it should not be reachable from the network unless you deliberately make it so
(`--serve-host`, which warns you when you do).

Each share panel shows its secrets first (a credential beats a permission
finding), then weak permissions, then interesting files. Findings are:

- **grouped by path** — one row per file, every finding for it stacked in the
  cell, rather than a row per finding;
- **ranked by severity** — a coloured left edge: red where a principal can
  rewrite the ACL or take ownership (Full Control, Write DAC, Write Owner),
  orange for write access, blue for read;
- **marked dir vs file** — a `DIR` tag, because a weak permission on a folder
  governs everything inside it and reads very differently from the same grant
  on one file;
- **de-duplicated** — identical findings collapse to one row with a `×N` count,
  which also makes it obvious if you've scanned into the same database twice.

---

## Tuning with rules.toml

All detection logic lives in `rules.toml`, loaded automatically from beside the
script (or `--rules /path/to/other.toml`). Edit it between scans — no code
changes. Anything the file doesn't mention keeps its built-in default, and a
rule that won't compile is reported and skipped rather than killing the scan.

**Precedence:** command-line flag → rules file → built-in default.

The sections:

### `[interesting]` — the review queue

```toml
[interesting]
executable_extensions = [".ps1", ".bat", ".exe", ...]   # tamperable scripts/binaries
sensitive_extensions  = [".config", ".env", ".bak", ...] # configs, keys, data stores
names  = ["web.config", "id_rsa", "groups.xml", ...]     # a finding on sight
hints  = ["passw", "credential", "secret", "token"]      # promote by substring
```

`names` and `hints` are why removing the document formats (`.docx`, `.pdf`…)
didn't lose anything important: `passwords.docx` is still caught by the `passw`
hint, whatever its extension, while thousands of ordinary Office files no longer
flood the report.

### `[readable]` — what content scanning may open

```toml
[readable]
extensions = [".config", ".env", ".ps1", ".cs", ...]   # text, small, scannable
names      = [".npmrc", "id_rsa", "id_ed25519", ...]    # extensionless files to read
max_bytes  = 2097152                                     # 2 MB size cap
```

Kept separate from `[interesting]` on purpose — this list is small text files
only, never the big binaries from the review queue. Source extensions
(`.cs`, `.java`, `.py`…) live here but **not** in `[interesting]`: you want to
*scan* source for hardcoded secrets, but you don't want every source file in a
repo flooding the report. They surface only if a content rule actually hits.

### `[shares]` — names to probe when enumeration is blocked

```toml
[shares]
common = ["SYSVOL", "NETLOGON", "Users", "Data", "Backups", ...]
```

Add client-specific names you've learned. Note this is a fixed list — it only
finds names on it, so it's a fallback, not a replacement for credentials that
let you enumerate properly.

### `[exclude]` — directories never descended into

```toml
[exclude]
directories = ["node_modules", ".git", "winsxs", "$recycle.bin", ...]
```

Dependency and build trees: thousands of files, never the interesting find, and
a big part of why an untuned scan never finishes. Matched case-insensitively on
the directory's own name.

### `[trustees]` — the untrusted principals

```toml
[trustees]
sids = [["S-1-1-0", "Everyone"], ["S-1-5-11", "Authenticated Users"], ...]
domain_rids = [["-513", "Domain Users"], ["-515", "Domain Computers"]]
```

An allow-ACE granting any of these is reported. Domain groups are matched by
the SID *suffix* (the `-513` of `Domain Users`), because the domain part changes
per environment.

### `[[secret_rules]]` and `[[keyword_rules]]` — the patterns

```toml
[[secret_rules]]
name = "web.config connectionString"
pattern = 'connectionString\s*=\s*"([^"]+)"'   # a Python regex on raw bytes
group = 1                                        # which capture group is the secret
# indicator = true     # set for a match that's safe to store verbatim (a PEM header)
# ignore_case = false  # default is case-insensitive
```

Add your own mid-engagement. `pattern` is a Python regex — write it in single
quotes so TOML doesn't mangle the backslashes. `group` is the capture group
holding the value (0 = the whole match). A rule that fails to compile is named
and skipped, so a typo can't break the scan.

---

## Reading the output

**Console**, as it runs — each entry tagged `[DIR ]` or `[FILE]`, secrets in
red:

```
  [DIR ] Finance
  [FILE] Finance/web.config
  [SECRET] web.config connectionString \\10.0.0.5\Data\Finance\web.config@77 — Serv…m1n! (len 59)
```

**Database** — `smbinspector.db` (or whatever you named it), holding shares,
files, permission findings and redacted secrets. Sensitive: it's in
`.gitignore`, keep it there.

**Dashboard** — the grouped, ranked web view described above.

> **One gotcha:** there's no concept of a scan *run* yet, so scanning twice into
> the same database appends everything again. Use a fresh database per scan; the
> `×N` markers on the dashboard will warn you if you forget.

---

## Full flag reference

| Flag | Purpose |
|---|---|
| `-i`, `--ip` | target a single host |
| `-t`, `--target-file` | file of targets, one per line |
| `-r`, `--range` | target a CIDR range (sweeps for SMB first) |
| `-u`, `--username` | username; omit for anonymous |
| `-p`, `--password` | password (prefer `--hidden`) |
| `--hidden` | prompt for the password |
| `-s`, `--share` | scan only this share, skipping enumeration |
| `--rules` | rules file (default: `rules.toml` beside the script) |
| `-A`, `--check-all-files` | read every file's ACL, not just dirs + name matches |
| `--content-scan` | open text-like files and scan for secrets |
| `--grep-keywords` | add the noisy generic keyword grep (needs `--content-scan`) |
| `--max-read-size` | largest file to content-scan, in bytes (default 2 MB) |
| `--serve` | start the dashboard when the scan finishes |
| `--serve-host` | address for `--serve` to bind (default `127.0.0.1`) |
| `--serve-port` | port for `--serve` (default `5000`) |

---

## Known limits

- **Single-threaded** — hosts are scanned one at a time, so large ranges are slow - which honestly may not be a bad thing for network traffic, but there should probably be an option to enable/disable.
- **NTLM only** — no Kerberos, so NTLM-restricted environments won't authenticate.
- **No DFS awareness** — shares behind a DFS namespace are scanned per replica,
  so the same files can be reported more than once. (And share permissions are
  per-server, not replicated — one replica can be wide open while others are
  locked down.)
- **Results accumulate** — no scan-run concept yet; use a fresh database per scan.
- **Interactive startup** — the database name is read from a prompt, so scans
  can't yet be fully scheduled or run unattended.