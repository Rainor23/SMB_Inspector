#!/bin/python3
"""
SMB Inspector — scan Windows/SMB network shares.

Reports three things:
  - weak permissions: allow-ACEs granting rights to untrusted principals such
    as Everyone, Anonymous, Authenticated Users or Domain Users
  - credentials inside file contents, with --content-scan. Always redacted:
    the rule that matched, the byte offset and a masked preview, so no usable
    credential reaches the console or the database
  - interesting files, flagged by extension and filename for manual review

Detection rules load from rules.toml; see --rules.

Only scan networks you are authorised to scan.
"""

from smb.SMBConnection import SMBConnection
from smb.security_descriptors import (
    ACE_TYPE_ACCESS_ALLOWED,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT,
    ACE_TYPE_ACCESS_ALLOWED_OBJECT,
)
from nmb.NetBIOS import NetBIOS
import argparse
import getpass
import io
import ipaddress
import os
import re
import socket
from dataclasses import dataclass

# tomllib is stdlib from Python 3.11; on
# anything older the built-in rules are used and --rules reports why.
try:
    import tomllib
except ImportError:                                         # pragma: no cover
    tomllib = None


# The DB layer is optional so a broken or absent Site/ package doesn't stop a
# scan. (Site/__init__.py calls input() at import time, which is why importing
# it prompts you for a database name — worth fixing separately.)
try:
    from Site import add_share, add_file, add_dangerous
    DB_AVAILABLE = True
except Exception as exc:                                    
    print(f"[!] Database disabled ({exc}); results will print only.")
    DB_AVAILABLE = False

# Secrets go to their own table. Imported separately so an older
# Site/__init__.py without add_secret() disables only the secrets table rather
# than silently disabling every database write.
try:
    from Site import add_secret
    SECRETS_DB = DB_AVAILABLE
except Exception:                                           
    SECRETS_DB = False

header = r'''
  ___ __  __ ___   ___ _  _ ___ ___ ___ ___ _____ ___  ___
 / __|  \/  | _ ) |_ _| \| / __| _ \ __/ __|_   _/ _ \| _ \
 \__ \ |\/| | _ \  | || .` \__ \  _/ _| (__  | || (_) |   /
 |___/_|  |_|___/ |___|_|\_|___/_| |___\___| |_| \___/|_|_\

By Rainerd0x21

'''

RED = '\033[91m'
GREEN = '\033[92m'
YELLOW = '\033[93m'
BLUE = '\033[94m'
END = '\033[0m'

# Console colour per severity level.
SEV_COLOUR = {"CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": BLUE}

# (bit, name for a file, name for a directory, is it a write, is it a takeover)
ACCESS_BITS = [
    (0x80000000, "Generic Read",      "Generic Read",      False, False),
    (0x40000000, "Generic Write",     "Generic Write",     True,  False),
    (0x20000000, "Generic Execute",   "Generic Execute",   False, False),
    (0x10000000, "Generic All",       "Generic All",       True,  True),
    (0x00100000, "Synchronize",       "Synchronize",       False, False),
    (0x00080000, "Write Owner",       "Write Owner",       True,  True),
    (0x00040000, "Write DAC",         "Write DAC",         True,  True),
    (0x00020000, "Read Control",      "Read Control",      False, False),
    (0x00010000, "Delete",            "Delete",            True,  False),
    (0x00000100, "Write Attributes",  "Write Attributes",  True,  False),
    (0x00000080, "Read Attributes",   "Read Attributes",   False, False),
    (0x00000040, "Delete Child",      "Delete Child",      True,  False),
    (0x00000020, "Execute",           "Traverse",          False, False),
    (0x00000010, "Write EA",          "Write EA",          True,  False),
    (0x00000008, "Read EA",           "Read EA",           False, False),
    (0x00000004, "Append Data",       "Add Subdirectory",  True,  False),
    (0x00000002, "Write Data",        "Add File",          True,  False),
    (0x00000001, "Read Data",         "List Directory",    False, False),
]

# Windows' own names for the common combinations, preferred when they match.
COMPOSITE_MASKS = [
    (0x001F01FF, "Full Control"),
    (0x001301BF, "Modify"),
    (0x001200A9, "Read & Execute"),
    (0x00120116, "Write"),
    (0x00120089, "Read"),
]

READ_BITS = 0x80000000 | 0x00000001 | 0x00000008 | 0x00000080


def describe_mask(mask, is_dir=False):
    """Turn an access mask into readable rights."""
    if mask == 0:
        return "None"
    for value, name in COMPOSITE_MASKS:
        if mask == value:
            return name
    names = [(d if is_dir else f) for bit, f, d, _, _ in ACCESS_BITS if mask & bit]
    return ", ".join(names) if names else f"Unknown (0x{mask:08X})"


def grants_write(mask):
    return any(mask & bit for bit, _, _, write, _ in ACCESS_BITS if write)


def grants_takeover(mask):
    """Write DAC / Write Owner / Generic All — the holder can grant itself anything else."""
    return any(mask & bit for bit, _, _, _, takeover in ACCESS_BITS if takeover)


def severity_of(mask, interesting=False):
    """
    Rank a finding so the important ones are findable in the output.

    Takeover and write are serious whatever the object is. Read access by a
    broad principal, though, is baseline on most shares (Authenticated Users
    can usually read everything), so on its own it's only a MEDIUM when the
    object itself is interesting — a sensitive name or extension. Read on
    anything else is a LOW: still recorded, but not competing with the real
    findings.
    """
    if grants_takeover(mask):
        return "CRITICAL"
    if grants_write(mask):
        return "HIGH"
    if mask & READ_BITS:
        return "MEDIUM" if interesting else "LOW"
    return None                       # read-nothing ACEs aren't worth reporting


# Principals that should not normally hold rights on sensitive data.
SIDS_DICT = {
    "S-1-1-0": "Everyone",
    "S-1-0-0": "NULL",
    "S-1-5-7": "Anonymous",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-32-545": "BUILTIN\\Users",
    "S-1-5-32-546": "BUILTIN\\Guests",
}

# Domain-relative RIDs: the domain part varies per environment, so these are
# matched by suffix. A share open to Domain Users is no better than one open
# to Everyone.
DOMAIN_RIDS = {"-513": "Domain Users", "-514": "Domain Guests", "-515": "Domain Computers"}

ALLOWED_ACE_TYPES = {
    ACE_TYPE_ACCESS_ALLOWED,
    ACE_TYPE_ACCESS_ALLOWED_OBJECT,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK,
    ACE_TYPE_ACCESS_ALLOWED_CALLBACK_OBJECT,
}
INHERIT_ONLY_ACE = 0x08

DANGEROUS_EXTENSIONS = {
    '.ps1', '.bat', '.cmd', '.sh', '.vbs', '.js', '.jar', '.py', '.com',
    '.pif', '.vb', '.scr', '.ws', '.wsh', '.msc', '.reg', '.app', '.ade',
    '.adp', '.lnk', '.vhd', '.exe', '.dll', '.msi', '.hta',
}
SENSITIVE_EXTENSIONS = {
    '.doc', '.docx', '.xls', '.xlsx', '.pdf', '.txt', '.csv', '.log', '.xml',
    '.json', '.sql', '.config', '.ini', '.env', '.key', '.pem', '.cer',
    '.pfx', '.p12', '.private', '.pub', '.ssh', '.backup', '.bak', '.db',
    '.mdb', '.sqlite', '.dbf', '.yml', '.yaml', '.kdbx', '.ppk', '.ovpn',
}
ALL_EXTENSIONS = DANGEROUS_EXTENSIONS | SENSITIVE_EXTENSIONS

INTERESTING_NAMES = {
    'web.config', 'app.config', 'unattend.xml', 'sysprep.inf', 'id_rsa',
    'id_dsa', 'id_ecdsa', 'id_ed25519', '.npmrc', '.git-credentials',
    'groups.xml', 'ntds.dit', 'shadow',
}
NAME_HINTS = ('passw', 'credential', 'secret', 'apikey', 'api_key', 'token')

SKIP_SHARES = ('ADMIN$', 'C$', 'IPC$', 'PRINT$', 'FAX$')

# Tried one by one when the server refuses to enumerate. A null session is
# often allowed to connect but not to list shares (RestrictAnonymous), which
# returns an empty list rather than an error — but connecting to a share whose
# name you already know still works. Override with [shares].common in the
# rules file.
COMMON_SHARES = (
    'SYSVOL', 'NETLOGON', 'Replication',
    'Users', 'Home', 'Profiles', 'Public', 'Share', 'Shares',
    'Data', 'Backup', 'Backups', 'Transfer', 'Software', 'Apps',
    'IT', 'Finance', 'HR', 'Common', 'Scans', 'Media', 'Temp',
)
MAX_DEPTH = 12          # also stops junction loops; a guess — tune later.

EXCLUDED_DIRS = frozenset({
    'node_modules', 'vendor', 'packages', 'obj', 'bin', '.git', 'winsxs',
})

READABLE_EXTS = frozenset({
    # config / text
    '.config', '.xml', '.ini', '.conf', '.cnf', '.toml', '.yml', '.yaml',
    '.json', '.properties', '.env', '.txt', '.inf', '.pem', '.key', '.ppk',
    # scripts
    '.ps1', '.psm1', '.psd1', '.bat', '.cmd', '.sh', '.vbs', '.js',
    # source
    '.cs', '.java', '.py', '.php', '.rb',
})
# Readable files that have no extension (matched on the whole basename).
READABLE_NAMES = frozenset({'.npmrc', '.git-credentials'})

CHUNK = 1 << 20          # 1 MB per SMB read — a guess, tune later.
OVERLAP = 1 << 10        # 1 KB of the previous chunk carried forward so a match
                         # straddling a chunk boundary isn't split in two.
MAX_READ_BYTES = 2 << 20  # 2 MB default size cap — a guess, tune later.

SECRET_RULES = [
    ("GPP cpassword",
     re.compile(rb'cpassword\s*=\s*"([^"]+)"', re.I), 1, False),
    ("web.config connectionString",
     re.compile(rb'connectionString\s*=\s*"([^"]+)"', re.I), 1, False),
    ("web.config machineKey",
     re.compile(rb'(?:validationKey|decryptionKey)\s*=\s*"([0-9A-Fa-f]{16,})"', re.I), 1, False),
    ("unattend.xml password",
     re.compile(rb'<Password>(?:(?!</Password>)[\s\S]){0,4000}?<Value>([^<]+)</Value>', re.I), 1, False),
    ("PowerShell -AsPlainText",
     re.compile(rb'''(["'])([^"']{1,120})\1\s*-AsPlainText''', re.I), 2, False),
    ("PEM private key",
     re.compile(rb'-----BEGIN[A-Z0-9 ]*PRIVATE KEY-----'), 0, True),
    ("AWS access key id",
     re.compile(rb'(?:AKIA|ASIA)[0-9A-Z]{16}'), 0, False),
    ("AWS secret access key",
     re.compile(rb'''aws_secret_access_key\s*=\s*["']?([A-Za-z0-9/+]{40})''', re.I), 1, False),
    ("Azure storage AccountKey",
     re.compile(rb'AccountKey\s*=\s*([A-Za-z0-9+/=]{40,})', re.I), 1, False),
    ("JDBC URL",
     re.compile(rb'''jdbc:[a-z0-9]+://[^\s"'<>]+''', re.I), 0, False),
    (".npmrc auth token",
     re.compile(rb'''_authToken\s*=\s*([^\s"']+)''', re.I), 1, False),
    (".npmrc password",
     re.compile(rb'''_password\s*=\s*([^\s"']+)''', re.I), 1, False),
]

KEYWORD_RULES = [
    ("credential keyword",
     re.compile(
         rb'''(?<![A-Za-z])(?:passwords?|passwd|pass|pwd|pw|secrets?|api[_-]?key|apikey|'''
         rb'''tokens?|key|login|credentials?|creds?)\s*[:=]+\s*["']?'''
         rb'''(?!(?:true|false|null|none|nil|yes|no|changeme|example|x{3,})\b)'''
         rb'''([^\s"'<>;,]{4,})''', re.I), 1, False),
]


def hidden_pass():
    return getpass.getpass(prompt="Enter Password ")


def read_target(path):
    """Read a host list. Blank lines and # comments are skipped."""
    hosts = []
    with open(path, "r") as handle:
        for line in handle:
            line = line.strip()
            if line and not line.startswith("#"):
                hosts.append(line)
    return hosts

DEFAULT_RULES_FILE = "rules.toml"


def _lower_set(values):
    return frozenset(str(v).lower() for v in values)


def _compile_rules(entries, where):
    out = []
    for i, entry in enumerate(entries):
        name = str(entry.get("name", f"{where} rule {i + 1}"))
        pattern = entry.get("pattern")
        if not pattern:
            print(f"{YELLOW}[!] {where}: '{name}' has no pattern — skipped.{END}")
            continue
        flags = re.I if entry.get("ignore_case", True) else 0
        try:
            regex = re.compile(str(pattern).encode(), flags)
        except re.error as exc:
            print(f"{YELLOW}[!] {where}: '{name}' is not a valid regex ({exc}) — skipped.{END}")
            continue
        out.append((name, regex, int(entry.get("group", 0)),
                    bool(entry.get("indicator", False))))
    return out


def load_rules(path):
    global DANGEROUS_EXTENSIONS, SENSITIVE_EXTENSIONS, ALL_EXTENSIONS
    global INTERESTING_NAMES, NAME_HINTS
    global READABLE_EXTS, READABLE_NAMES, MAX_READ_BYTES
    global EXCLUDED_DIRS, SIDS_DICT, DOMAIN_RIDS, COMMON_SHARES
    global SECRET_RULES, KEYWORD_RULES

    if tomllib is None:
        print(f"{YELLOW}[!] Python 3.11+ is needed to read {path}; "
              f"using built-in rules.{END}")
        return False
    if not os.path.exists(path):
        return False

    try:
        with open(path, "rb") as handle:      # tomllib requires binary mode
            cfg = tomllib.load(handle)
    except Exception as exc:                                
        print(f"{YELLOW}[!] {path}: {exc} — using built-in rules.{END}")
        return False

    sec = cfg.get("interesting", {})
    if "executable_extensions" in sec:
        DANGEROUS_EXTENSIONS = _lower_set(sec["executable_extensions"])
    if "sensitive_extensions" in sec:
        SENSITIVE_EXTENSIONS = _lower_set(sec["sensitive_extensions"])
    # Derived, so it has to be rebuilt whenever either half changes.
    ALL_EXTENSIONS = DANGEROUS_EXTENSIONS | SENSITIVE_EXTENSIONS
    if "names" in sec:
        INTERESTING_NAMES = _lower_set(sec["names"])
    if "hints" in sec:
        NAME_HINTS = tuple(str(h).lower() for h in sec["hints"])

    sec = cfg.get("readable", {})
    if "extensions" in sec:
        READABLE_EXTS = _lower_set(sec["extensions"])
    if "names" in sec:
        READABLE_NAMES = _lower_set(sec["names"])
    if "max_bytes" in sec:
        MAX_READ_BYTES = int(sec["max_bytes"])

    sec = cfg.get("shares", {})
    if "common" in sec:
        COMMON_SHARES = tuple(str(n) for n in sec["common"])

    sec = cfg.get("exclude", {})
    if "directories" in sec:
        EXCLUDED_DIRS = _lower_set(sec["directories"])

    sec = cfg.get("trustees", {})
    if "sids" in sec:
        # sid_name() upper-cases before lookup, so the keys must be upper too.
        SIDS_DICT = {str(k).upper(): str(v) for k, v in sec["sids"]}
    if "domain_rids" in sec:
        DOMAIN_RIDS = {str(k): str(v) for k, v in sec["domain_rids"]}

    if "secret_rules" in cfg:
        SECRET_RULES = _compile_rules(cfg["secret_rules"], "secret_rules")
    if "keyword_rules" in cfg:
        KEYWORD_RULES = _compile_rules(cfg["keyword_rules"], "keyword_rules")

    return True


def _ext(base):
    """
    Extension of a base name, handling dotfiles.

    os.path.splitext(".env") returns ("", ".env")? No — it returns (".env", "")
    and treats a leading-dot name as extensionless, so a rule for ".env" never
    matches. Here a name that is nothing but a dotted suffix (".env", ".npmrc")
    is treated as being that extension.
    """
    root, ext = os.path.splitext(base)
    if not ext and base.startswith("."):
        return base
    return ext


def is_interesting(full_path):
    base = os.path.basename(full_path.replace("\\", "/")).lower()
    if base in INTERESTING_NAMES:
        return True
    if any(hint in base for hint in NAME_HINTS):
        return True
    return _ext(base) in ALL_EXTENSIONS


def sid_name(sid):
    """Return the friendly name if this SID is one we care about, else None."""
    text = str(sid).upper()
    if text in SIDS_DICT:
        return SIDS_DICT[text]
    if text.startswith("S-1-5-21-"):
        for rid, name in DOMAIN_RIDS.items():
            if text.endswith(rid):
                return name
    return None


@dataclass
class ScanOptions:
    check_all_files: bool = False
    content_scan: bool = False
    grep_keywords: bool = False
    max_read_bytes: int = MAX_READ_BYTES


# ==========================================================================
# Reading and scanning file content.
# ==========================================================================

def is_readable(filename):
    """Is this file one we're willing to open and scan? (name/extension only)."""
    base = filename.lower()
    if base in READABLE_NAMES:
        return True
    return _ext(base) in READABLE_EXTS


def mask_secret(text):
    """A preview that proves what we found without storing the secret itself."""
    s = text.strip()
    n = len(s)
    if n <= 8:
        return "*" * n
    return f"{s[:4]}\u2026{s[-4:]} (len {n})"


def _record_secret(state, share, rule, label, offset, secret_bytes, label_only):
    """
    Add one credential hit to the scan state.

    Values are always redacted. An indicator rule (label_only) matches
    something safe to record verbatim, such as a PEM header line; everything
    else becomes a masked preview, so neither the console output nor the
    results database ever holds a usable credential.
    """
    text = secret_bytes.decode("utf-8", "replace")
    preview = text.strip() if label_only else mask_secret(text)

    state.secrets.append({
        "rule": rule, "path": label, "offset": offset, "preview": preview,
    })
    print(f"  {RED}[SECRET] {rule} {label}@{offset} \u2014 {preview}{END}")

    if SECRETS_DB:
        try:
            add_secret(label, rule, offset, preview, share)
        except Exception as exc:                            # noqa: BLE001
            print(f"  [!] DB write failed: {exc}")


def scan_file_content(connection, share, rel_path, size, label, opts, state):
    path = "/" + rel_path
    offset = 0
    carry = b""
    carry_start = 0            # absolute file offset where `carry` begins
    seen = set()               # (rule, absolute offset) already reported

    # The targeted rules always run; the noisy keyword grep only when asked.
    rules = (SECRET_RULES + KEYWORD_RULES) if opts.grep_keywords else SECRET_RULES

    while offset < size:
        want = min(CHUNK, size - offset)
        buf = io.BytesIO()
        try:
            connection.retrieveFileFromOffset(share, path, buf, offset, want)
        except Exception:                                   
            return                                          # unreadable file is normal
        chunk = buf.getvalue()
        if not chunk:
            break

        window = carry + chunk
        for rule, regex, group, label_only in rules:
            for m in regex.finditer(window):
                secret = m.group(group) if group else m.group(0)
                if secret is None:
                    continue
                start_rel = m.start(group) if group else m.start(0)
                abs_off = carry_start + start_rel
                key = (rule, abs_off)
                if key in seen:
                    continue
                seen.add(key)
                _record_secret(state, share, rule, label, abs_off, secret, label_only)

        offset += len(chunk)
        carry = window[-OVERLAP:] if len(window) > OVERLAP else window
        carry_start = offset - len(carry)


class ScanState:
    def __init__(self, host, opts):
        self.host = host
        self.opts = opts
        self.shares = []
        self.interesting = []
        self.findings = []
        self.secrets = []        # redacted credential hits


def check_permissions(connection, share, rel_path, is_dir, state, label, interesting):
    try:
        info = connection.getSecurity(share, rel_path or "/")
    except Exception:                                       
        return                                              # unreadable ACL is normal

    if not info or not info.dacl:
        return
    seen = set()

    for ace in info.dacl.aces:
        if ace.type not in ALLOWED_ACE_TYPES:
            continue
        if ace.flags & INHERIT_ONLY_ACE:
            continue

        who = sid_name(ace.sid)
        if who is None:
            continue

        severity = severity_of(ace.mask, interesting)
        if severity is None:
            continue

        rights = describe_mask(ace.mask, is_dir)

        key = (who, rights)
        if key in seen:
            continue
        seen.add(key)

        colour = SEV_COLOUR.get(severity, YELLOW)
        what = "dir " if is_dir else "file"
        print(f"  {colour}[{severity}] {what} {label} — {rights} to {who}{END}")

        state.findings.append((label, who, rights, severity))
        if DB_AVAILABLE:
            try:
                add_dangerous(label, f"{rights} ({who})", share, is_dir)
            except Exception as exc:                        
                print(f"  [!] DB write failed: {exc}")


def walk_share(connection, share, state):
    opts = state.opts
    queue = [("", 0)]
    visited = {""}

    while queue:
        rel_dir, depth = queue.pop(0)
        # Paths are built with "/" because that is what pysmb's listPath and
        # retrieveFileFromOffset expect; they are shown with "\\" because that
        # is what the operator will type into Explorer.
        display = "\\" + rel_dir.replace("/", "\\") if rel_dir else "\\"
        print(f"\n{YELLOW}Listing {share}{display}{END}")
        print("--------------------------------")

        try:
            entries = connection.listPath(share, rel_dir or "/")
        except Exception as exc:                            
            # An unreadable subdirectory is normal — often it's the very
            # thing being audited. Carry on rather than abandoning the share.
            print(f"  {RED}cannot list {display}: {exc}{END}")
            continue

        for entry in entries:
            if entry.filename in (".", ".."):
                continue

            rel_path = f"{rel_dir}/{entry.filename}" if rel_dir else entry.filename
            label = f"\\\\{state.host}\\{share}\\" + rel_path.replace("/", "\\")

            # excluded directory is listed, ACL-checked, scanned or recursed.
            if entry.isDirectory and entry.filename.lower() in EXCLUDED_DIRS:
                print(f"  {BLUE}[DIR ]{END} {rel_path}  (skipped — excluded directory)")
                continue

            # Bracketed and colour-coded: a weak permission on a directory
            # governs everything inside it, so it reads very differently from
            # the same grant on a single file.
            kind = f"{BLUE}[DIR ]{END}" if entry.isDirectory else "[FILE]"

            interesting = is_interesting(rel_path)
            if interesting:
                print(f"  {kind} {GREEN}{rel_path}{END}")
                state.interesting.append(label)
                if DB_AVAILABLE:
                    try:
                        add_file(label, share, entry.isDirectory)
                    except Exception as exc:                
                        print(f"  [!] DB write failed: {exc}")
            else:
                print(f"  {kind} {rel_path}")

            if entry.isDirectory or interesting or opts.check_all_files:
                check_permissions(connection, share, rel_path, entry.isDirectory, state, label, interesting)

            if opts.content_scan and not entry.isDirectory:
                size = getattr(entry, "file_size", 0) or 0
                if 0 < size <= opts.max_read_bytes and is_readable(entry.filename):
                    scan_file_content(connection, share, rel_path, size, label, opts, state)

            if entry.isDirectory:
                key = rel_path.lower()
                if key not in visited and depth + 1 < MAX_DEPTH:
                    visited.add(key)
                    queue.append((rel_path, depth + 1))


def probe_shares(connection, state):
    """
    Try COMMON_SHARES by name when enumeration returned nothing.

    A share that cannot be listed can still be connected to, so this is the
    difference between reporting a host as empty and actually finding its
    data. Only readable shares show up: an unreadable one raises just as a
    non-existent one does.
    """
    found = []
    for name in COMMON_SHARES:
        try:
            connection.listPath(name, "/")
        except Exception:                                   # noqa: BLE001
            continue
        print(f"{GREEN}Found share Name: {name}{END}  (by name, not enumeration)")
        state.shares.append(name)
        found.append(name)
        if DB_AVAILABLE:
            try:
                add_share(name)
            except Exception as exc:                        # noqa: BLE001
                print(f"  [!] DB write failed: {exc}")
    return found


def list_shares(connection, state):
    """Return the names of the shares worth walking."""
    try:
        shares = connection.listShares()
    except Exception as exc:                                
        print(f"{RED}Failed to list shares: {exc}{END}")
        return []

    # A null session is often allowed to connect but not to enumerate
    # (RestrictAnonymous), which returns an empty list rather than an error.
    # Without this it looks identical to a host with no shares at all.
    if not shares:
        print(f"{YELLOW}No shares returned — the server may allow anonymous "
              f"login but restrict enumeration.{END}")
        print(f"{YELLOW}    Trying {len(COMMON_SHARES)} common names...{END}")
        found = probe_shares(connection, state)
        if not found:
            print(f"{YELLOW}    None reachable. If you know a share name, "
                  f"use -s NAME.{END}")
        return found

    print("\nFound Shares:")
    print("==========================================\n")
    for share in shares:
        if share.name.upper() in SKIP_SHARES:
            print(f"  skipping {share.name}")
            continue
        print(f"{GREEN}Found share Name: {share.name}{END}")
        state.shares.append(share.name)
        if DB_AVAILABLE:
            try:
                add_share(share.name)
            except Exception as exc:                        
                print(f"  [!] DB write failed: {exc}")
    return state.shares


def summarise(state):
    print(f"\n{BLUE}Scan of {state.host} complete.{END}")
    print("--------------------------------")
    print(f"Shares: {len(state.shares)}  "
          f"Interesting files: {len(state.interesting)}  "
          f"Findings: {len(state.findings)}  "
          f"Secrets: {len(state.secrets)}")

    for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        hits = [f for f in state.findings if f[3] == level]
        if hits:
            print(f"\n{SEV_COLOUR.get(level, YELLOW)}{level} ({len(hits)}){END}")
            for label, who, rights, _ in hits:
                print(f"  {label} — {rights} to {who}")

    if state.secrets:
        print(f"\n{RED}SECRETS ({len(state.secrets)}){END}")
        for s in state.secrets:
            print(f"  {s['rule']} {s['path']}@{s['offset']} — {s['preview']}")


def scan_host(host, username, password, opts, only_share=None):
    """Scan one host. All state is local, so hosts can't contaminate each other."""
    state = ScanState(host, opts)
    print(f"\n{YELLOW}==========================================={END}")
    print(f"{YELLOW}Scanning {host}{END}")

    try:
        # Empty strings, not None: pysmb calls username.encode() while building
        # the NTLM message, so None raises AttributeError before a packet is
        # ever sent. Two empty strings are what an anonymous null session
        # actually looks like on the wire.
        connection = SMBConnection(username or "", password or "",
                                   'Client', host, is_direct_tcp=True)
        authenticated = connection.connect(host, 445)
    except Exception as exc:
        print(f"{RED}Failed to connect to {host}: {exc}{END}")
        return state

    # connect() reports a rejected login by returning False rather than raising.
    # Without this check the scan carries on against an unauthenticated session
    # and fails later with "SMB connection not authenticated" from listShares(),
    # which points at the wrong place entirely.
    if not authenticated:
        who = f"user {username!r}" if username else "anonymous (null session)"
        print(f"{RED}{host}: authentication rejected as {who}.{END}")
        if not username:
            print(f"{YELLOW}    Most hosts refuse null sessions. Try -u guest -p '' "
                  f"or real credentials with -u and --hidden.{END}")
        try:
            connection.close()
        except Exception:
            pass
        return state

    try:
        name = NetBIOS().queryIPForName(host, timeout=1)
        if name:
            print(f"Connected to - {YELLOW}{name[0] if isinstance(name, list) else name}{END}")
    except Exception:                                       
        pass

    try:
        shares = [only_share] if only_share else list_shares(connection, state)
        if only_share:
            state.shares.append(only_share)
        for share in shares:
            walk_share(connection, share, state)
        summarise(state)
    except Exception as exc:                                
        print(f"{RED}Error scanning {host}: {exc}{END}")
    finally:
        try:
            connection.close()
        except Exception:                                   
            pass

    return state


def smb_is_open(ip, timeout=1):
    for port in (445, 139):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((str(ip), port)) == 0:
                return True
        finally:
            sock.close()
    return False


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def serve_dashboard(host, port):
    """
    Start the results dashboard after a scan, when --serve is given.

    Scanning and viewing stay separate processes by default: a scan may run
    unattended or on a schedule, and a dashboard that serves discovered
    credentials should not start as a side effect of one. This is the opt-in
    convenience path for the common case of scanning and then looking.

    Starting goes through Site.run.apprun() so there is one place that knows
    how to start the server, whichever way you reach it.
    """
    if not DB_AVAILABLE:
        print(f"{YELLOW}[!] --serve needs the database, which is disabled. "
              f"Nothing to show.{END}")
        return

    try:
        from Site.run import apprun
    except Exception as exc:                               
        print(f"{RED}[!] Could not start the dashboard: {exc}{END}")
        return

    if host not in ("127.0.0.1", "localhost", "::1"):
        print(f"{RED}[!] Serving on {host} exposes the dashboard beyond this "
              f"machine. It renders discovered credentials and has no "
              f"authentication.{END}")

    print(f"\n{GREEN}Dashboard on http://{host}:{port}{END}  (Ctrl-C to stop)")
    try:
        apprun(host=host, port=port)
    except KeyboardInterrupt:
        print(f"\n{BLUE}Dashboard stopped.{END}")
    except Exception as exc:                                
        print(f"{RED}[!] Dashboard failed: {exc}{END}")


def main():
    parser = argparse.ArgumentParser(description="SMB Recursive File List Script")
    group = parser.add_mutually_exclusive_group()
    passwords = parser.add_mutually_exclusive_group()
    group.add_argument('-i', '--ip', dest='ip', default=None, help="Target SMB server IP address.")
    group.add_argument('-t', '--target-file', dest='target', default=None, help="Target file for scanning multiple hosts.")
    group.add_argument('-r', '--range', dest='range', help="Target SMB CIDR range.")
    parser.add_argument('-u', '--username', dest='username', help="Target SMB username.")
    passwords.add_argument('-p', '--password', dest='password', help="Target SMB user password.")
    passwords.add_argument('--hidden', dest='hidden', default=False,
                           action=argparse.BooleanOptionalAction, help='Prompt for the password')
    parser.add_argument('-v', '--verbose', dest='verbose', default=False,
                        action=argparse.BooleanOptionalAction, help='More verbose output.')
    parser.add_argument('-s', '--share', dest='share', default=None, help='Scan only this share.')
    # binds a port can't be run unattended, and the dashboard shows secrets.
    parser.add_argument('--serve', dest='serve', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Start the dashboard when the scan finishes. '
                             'Off by default; the dashboard can also be run on '
                             'its own with "python3 -m Site.run".')
    parser.add_argument('--serve-host', dest='serve_host', default='127.0.0.1',
                        help='Address for --serve to bind (default 127.0.0.1). '
                             'Anything else exposes discovered credentials to '
                             'the network, since the dashboard has no auth.')
    parser.add_argument('--serve-port', dest='serve_port', type=int, default=5000,
                        help='Port for --serve (default 5000).')
    parser.add_argument('--rules', dest='rules', default=None,
                        help=f'TOML rules file to load (default: {DEFAULT_RULES_FILE} '
                             f'beside this script, if present). Values in the file '
                             f'override the built-in rules; command-line flags '
                             f'override the file.')
    # file, not just directories and name-matched files.
    parser.add_argument('-A', '--check-all-files', dest='check_all_files', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Read the ACL of every file, not just directories and '
                             'name-matched files. Thorough, but slow on large shares.')
    parser.add_argument('--content-scan', dest='content_scan', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Open small text-like files and scan their content for '
                             'credential patterns. Off by default: opening many files '
                             'changes the detection profile and can look like exfil '
                             'tooling to DLP/EDR.')
    parser.add_argument('--grep-keywords', dest='grep_keywords', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Also grep for generic credential keywords (pass, pwd, pw, '
                             'key, token, secret, login, creds...) assigned to a value. '
                             'Noisy — trips on config keys and variable names. Needs '
                             '--content-scan.')
    parser.add_argument('--max-read-size', dest='max_read_size', type=int, default=None,
                        help='Largest file to content-scan, in bytes. Overrides '
                             'readable.max_bytes in the rules file; both default '
                             'to 2 MB.')
    args = parser.parse_args()

    rules_path = args.rules or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), DEFAULT_RULES_FILE)
    loaded = load_rules(rules_path)
    if args.rules and not loaded:
        parser.error(f"could not load rules file {args.rules!r}")
        return

    password = hidden_pass() if args.hidden else args.password
    opts = ScanOptions(
        check_all_files=args.check_all_files,
        content_scan=args.content_scan,
        grep_keywords=args.grep_keywords,
        max_read_bytes=(args.max_read_size if args.max_read_size is not None
                        else MAX_READ_BYTES),
    )
    print(header)

    if loaded:
        print(f"{GREEN}[*] Rules loaded from {rules_path}{END}")
        print(f"    {len(ALL_EXTENSIONS)} interesting extensions, "
              f"{len(READABLE_EXTS)} readable, {len(SECRET_RULES)} secret rules, "
              f"cap {opts.max_read_bytes} bytes.")
    else:
        print(f"{YELLOW}[*] Using built-in rules (no {DEFAULT_RULES_FILE} found).{END}")

    if args.content_scan:
        print(f"{YELLOW}[*] Content scanning enabled — this opens many files and can "
              f"look like exfil tooling to DLP/EDR. Use only where you're authorised.{END}")
    if args.grep_keywords and not args.content_scan:
        print(f"{YELLOW}[*] --grep-keywords has no effect without --content-scan.{END}")
    elif args.grep_keywords:
        print(f"{YELLOW}[*] --grep-keywords: generic keyword grep is heuristic and will "
              f"raise false positives on config keys and variable names.{END}")

    if args.ip:
        targets = [args.ip]
    elif args.target:
        targets = [h for h in read_target(args.target) if _is_ip(h)]
    elif args.range:
        print("Sweeping for SMB...")
        try:
            network = ipaddress.ip_network(args.range, strict=False)
        except ValueError as exc:
            parser.error(f"invalid CIDR range {args.range!r}: {exc}")
            return
        targets = [str(ip) for ip in network.hosts() if smb_is_open(ip)]
        print(f"{len(targets)} host(s) responding on SMB.\n")
    else:
        parser.error("supply one of -i, -t or -r")
        return

    if not targets:
        print("No targets to scan.")
        return

    total_findings = 0
    for host in targets:
        state = scan_host(host, args.username, password, opts, args.share)
        total_findings += len(state.findings)

    if len(targets) > 1:
        print(f"\n{BLUE}All done. {len(targets)} host(s), {total_findings} finding(s).{END}")

    if args.serve:
        serve_dashboard(args.serve_host, args.serve_port)

if __name__ == "__main__":
    main()