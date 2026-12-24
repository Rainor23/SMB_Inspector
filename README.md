<br>
<div align="center">
  <img src="https://github.com/Rainor23/smb_inspector/assets/45594693/76ca4544-6037-4bba-870d-30862ad8ec03" alt="SMB Inspector logo">
</div>

<br>

<div align="center">
  <strong>SMB Inspector</strong><br>
  Find exposed files and weak permissions on Windows network shares.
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

SMB Inspector connects to Windows/Samba file shares, walks them, and reports two
things:

**Interesting files** — scripts, configuration, backups, key material and
documents, matched by extension.

**Weak permissions** — files and folders whose ACL grants rights to principals
that shouldn't have them, such as `Everyone`, `Anonymous` or
`Authenticated Users`. A share that anyone on the network can write to is how a
single foothold becomes domain-wide.

It's built for two audiences: penetration testers mapping what a compromised
account can reach, and defenders auditing their own file servers before someone
else does.

## Screenshots

![Scan output](https://github.com/Rainor23/SMB_Inspector/assets/45594693/113a89c6-6077-4e80-86fc-efa248f4f07b)

![HTML report](https://github.com/Rainor23/SMB_Inspector/assets/45594693/55d53e38-d962-4c63-8572-a07942128745)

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

# Just one named share
python3 smb_inspector.py -i 10.0.0.5 -u audit --hidden -s Finance
```

### Options

| Flag | Long form | Description |
|---|---|---|
| `-i` | `--ip` | Target a single host |
| `-t` | `--target-file` | File of targets, one per line |
| `-r` | `--range` | Target a CIDR range |
| `-u` | `--username` | Username to authenticate with |
| `-p` | `--password` | Password — prefer `--hidden` |
| | `--hidden` | Prompt for the password instead of passing it on the command line |
| `-s` | `--share` | Scan only this share |
| `-v` | `--verbose` | More output |

`-i`, `-t` and `-r` are mutually exclusive — pick one.

## How it works

1. **Connect** over SMB and authenticate.
2. **Enumerate shares**, skipping administrative ones (`ADMIN$`, `C$`, `IPC$`).
3. **Walk each share** recursively, listing files and directories.
4. **Match file names** against the interesting and sensitive extension lists.
5. **Read each object's DACL** and flag any allow-rule granting rights to an
   untrusted principal.
6. **Store the results** in SQLite and render them to an HTML dashboard.

## Output

- A live console report, colour-coded as the scan runs
- A SQLite database of shares, files and findings
- An HTML dashboard served by the Flask app in `Site/`

> [!CAUTION]
> Scan output names exposed files and may contain sensitive paths. The database
> and any exports are excluded by `.gitignore` — keep it that way, and don't
> commit results to a public repository.

## Known limitations

- **Single-threaded.** Hosts are scanned one after another, so large ranges are
  slow.
- **NTLM only.** No Kerberos, so environments that have restricted NTLM won't
  authenticate.
- **No DFS awareness.** Shares published through a DFS namespace get scanned per
  replica, so the same files can be reported more than once.
- **Permission checks are per-file**, which costs several SMB round trips per
  object and slows down large shares considerably.

## Roadmap

- [x] Scan single hosts, host files and CIDR ranges
- [x] Match interesting and sensitive file extensions
- [x] Report weak file and folder permissions
- [x] Store results in a database rather than flat text files
- [x] HTML dashboard
- [ ] Concurrent host scanning
- [ ] Detection rules in a config file rather than hardcoded lists
- [ ] Content scanning — search inside files for credentials and keys
- [ ] Deduplicate findings across replicas
- [ ] Compare runs over time, to show what's new and what's been fixed
- [ ] Port to Go for a single static binary with no runtime dependencies

## Contributing

Issues and pull requests are welcome. If you're reporting a bug, the scan
command you ran and the output around the failure are the most useful things to
include.

## Licence

MIT — see [LICENSE](LICENSE).
