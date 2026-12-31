<br>
<div align="center">
  <img src="https://github.com/Rainor23/smb_inspector/assets/45594693/76ca4544-6037-4bba-870d-30862ad8ec03" alt="SMB Inspector logo">
</div>

<br>

<div align="center">
  <strong>SMB Inspector</strong><br>
  Find exposed files, weak permissions and leaked credentials on Windows network shares.
</div>

<div align="center">
  <br>
  <img src="https://img.shields.io/badge/python-3.11%2B-blue" alt="Python 3.11+">
  <img src="https://img.shields.io/badge/license-MIT-green" alt="MIT licence">
  <img src="https://img.shields.io/badge/status-active%20development-orange" alt="Active development">
</div>

<br>

> [!WARNING]
> **Only scan networks you are authorised to scan.** Scanning without
> permission is illegal in most jurisdictions. You are responsible for how you
> use this tool.

> [!NOTE]
> This is under active development. It works, but expect rough edges — treat it
> as a lab and CTF tool for now rather than something to point at a production
> estate unsupervised.

---

## What it does

SMB Inspector connects to Windows/Samba file shares, walks them, and reports
three things:

**Weak permissions** — files and folders whose ACL grants rights to principals
that shouldn't have them, such as `Everyone`, `Anonymous`, `Authenticated
Users` or `Domain Users`. A share that anyone on the network can write to is
how a single foothold becomes domain-wide.

**Credentials in file contents** — with `--content-scan`, small text-like files
are opened and matched against credential patterns: Group Policy Preferences
`cpassword`, connection strings and machine keys in `web.config`, plaintext
passwords in `unattend.xml`, PowerShell `-AsPlainText`, private key headers,
AWS and Azure keys. Matches are stored redacted by default.

**Interesting files** — scripts, configuration, backups and key material,
matched by extension and filename, for a human to review.

It's built for two audiences: penetration testers mapping what a compromised
account can reach, and defenders auditing their own file servers before someone
else does.

## Screenshots

Results are grouped by share, with one row per path:

![SMB Inspector dashboard](docs/dashboard-example.png)

Each finding is ranked — red for rights that let a principal rewrite the ACL or
take ownership, orange for write access, blue for read. Credentials found
inside files get their own section and their own colour, because a working
password is a different kind of problem from a loose permission, not a more
severe one.

See the [full dashboard](docs/dashboard-example-full.png) for a complete scan,
or the console output as a scan runs:

![Scan output](https://github.com/Rainor23/SMB_Inspector/assets/45594693/113a89c6-6077-4e80-86fc-efa248f4f07b)

## Installation

Requires Python 3.11 or later.

```bash
git clone https://github.com/Rainor23/SMB_Inspector.git
cd SMB_Inspector

python3 -m venv .venv
source .venv/bin/activate          # Windows: .venv\Scripts\activate

pip install --require-hashes --only-binary :all: -r requirements.txt
```

Dependencies are pinned by hash. `--require-hashes` rejects anything whose bytes
don't match, and `--only-binary` refuses source distributions, which would
otherwise run arbitrary code at install time.

## Usage

```bash
# A single host, prompting for the password so it stays out of shell history
python3 smb_inspector.py -i 10.0.0.5 -u audit --hidden

# A list of hosts, one per line
python3 smb_inspector.py -t targets.txt -u audit --hidden

# Sweep a CIDR range for anything listening on SMB, then scan it
python3 smb_inspector.py -r 10.0.0.0/24 -u audit --hidden

# Hunt for credentials inside files, then open the dashboard
python3 smb_inspector.py -i 10.0.0.5 -u audit --hidden --content-scan --serve
```

The dashboard can also be started on its own at any time:

```bash
python3 -m Site.run
```

### Options

**Targets** — `-i`, `-t` and `-r` are mutually exclusive; pick one.

| Flag | Long form | Description |
|---|---|---|
| `-i` | `--ip` | Target a single host |
| `-t` | `--target-file` | File of targets, one per line |
| `-r` | `--range` | Target a CIDR range |
| `-s` | `--share` | Scan only this share |

**Credentials**

| Flag | Long form | Description |
|---|---|---|
| `-u` | `--username` | Username to authenticate with |
| `-p` | `--password` | Password — prefer `--hidden` |
| | `--hidden` | Prompt for the password instead of passing it on the command line |

**Scanning**

| Flag | Description |
|---|---|
| `--rules PATH` | TOML rules file (default: `rules.toml` beside the script) |
| `-A`, `--check-all-files` | Read the ACL of every file, not just directories and name-matched ones. Thorough, but slow on large shares |
| `-v`, `--verbose` | More output |

**Content scanning** — off by default.

| Flag | Description |
|---|---|
| `--content-scan` | Open small text-like files and match them against credential patterns |
| `--capture-secrets` | Store the full matched value rather than a masked preview |
| `--grep-keywords` | Also grep for generic credential keywords. Noisy — trips on ordinary config keys |
| `--max-read-size N` | Largest file to open, in bytes (default 2 MB) |

**Dashboard**

| Flag | Description |
|---|---|
| `--serve` | Start the dashboard when the scan finishes |
| `--serve-host` | Address to bind (default `127.0.0.1`) |
| `--serve-port` | Port (default `5000`) |

## Configuration

Detection rules live in `rules.toml` beside the script, so they can be tuned
between scans without touching code:

- `[interesting]` — extensions, filenames and name fragments that put a file in
  the review queue
- `[readable]` — which files content scanning may open, and the size cap
- `[exclude]` — directory names never descended into (`node_modules`, `.git`,
  `winsxs` and friends)
- `[trustees]` — SIDs treated as untrusted
- `[[secret_rules]]` — the credential patterns

Anything the file doesn't mention keeps its built-in default, so a partial
config degrades gracefully rather than producing a scan that quietly finds
nothing. A rule that won't compile is reported by name and skipped. Command-line
flags override the file; the file overrides the built-in defaults.

## How it works

1. **Connect** over SMB and authenticate.
2. **Enumerate shares**, skipping administrative ones (`ADMIN$`, `C$`, `IPC$`).
3. **Walk each share** breadth-first, with a depth limit and excluded
   directories.
4. **Match names** against the interesting extensions and filename rules.
5. **Read DACLs** for directories and name-matched files, flagging any
   allow-rule that grants rights to an untrusted principal. Deny rules and
   inherit-only rules are ignored.
6. **Scan file contents** for credential patterns, if `--content-scan` is on.
7. **Store the results** in SQLite and render them to the dashboard.

## Output

- A live console report, colour-coded by severity as the scan runs
- A SQLite database of shares, files, permission findings and redacted secrets
- An HTML dashboard, grouped by share

> [!CAUTION]
> Results name exposed files and include credential previews. The database is
> excluded by `.gitignore` — keep it that way, and don't commit results to a
> public repository. The dashboard has no authentication and binds to loopback
> by default for the same reason.

Secrets are stored **redacted** — the rule that matched, the byte offset, and a
masked preview such as `Pa55…w0rd (len 12)`. `--capture-secrets` keeps full
values in the scanner's console output and memory, but never writes them to the
database, so the results file does not become a plaintext credential store.

## Known limitations

- **Single-threaded.** Hosts are scanned one after another, so large ranges are
  slow.
- **NTLM only.** No Kerberos, so environments that have restricted NTLM won't
  authenticate.
- **No DFS awareness.** Shares published through a DFS namespace get scanned per
  replica, so the same files can be reported more than once.
- **Results accumulate.** There is no concept of a scan run yet, so scanning
  repeatedly into the same database appends every finding again. Use a fresh
  database per scan; the dashboard marks repeated entries with a `×N` count.
- **Interactive only.** The database name is read from a prompt at startup, so
  scans can't yet be scheduled or run unattended.

## Roadmap

- [x] Scan single hosts, host files and CIDR ranges
- [x] Match interesting and sensitive file extensions
- [x] Report weak file and folder permissions
- [x] Store results in a database rather than flat text files
- [x] HTML dashboard
- [x] Detection rules in a config file rather than hardcoded lists
- [x] Content scanning — search inside files for credentials and keys
- [ ] Concurrent host scanning
- [ ] Scan runs, so repeat scans are separate and comparable
- [ ] Compare runs over time, to show what's new and what's been fixed
- [ ] Deduplicate findings across DFS replicas
- [ ] Port to Go for a single static binary with no runtime dependencies

## Contributing

Issues and pull requests are welcome. If you're reporting a bug, the scan
command you ran and the output around the failure are the most useful things to
include.

## Licence

MIT — see [LICENSE](LICENSE).