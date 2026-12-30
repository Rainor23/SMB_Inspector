#!/bin/python3
"""
SMB Inspector — patched.

Drop-in replacement for smb_inspector.py. Same Site/DB calls and colours; the
six correctness bugs below are each marked FIX.

Step 1 of the rework (performance + dependencies) is marked STEP1:
  - ACLs are read only for directories and name-matched files by default;
    --check-all-files restores the old "every file" behaviour.
  - Well-known dependency/build directories are not descended into.
  - netaddr is gone; the stdlib ipaddress module does the same job.

Step 3 (content scanning for credentials) is marked STEP3:
  - --content-scan opens small, text-like files and regex-matches them for
    credential patterns. Off by default. Gated on a readable-extension set and
    a size cap read from listPath metadata, so the gate costs no round trips.
  - Findings are redacted by default (rule name, offset, masked preview). Full
    secret values are stored only with --capture-secrets.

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

# STEP2 — rules load from a TOML file. tomllib is stdlib from Python 3.11; on
# anything older the built-in rules are used and --rules reports why.
try:
    import tomllib
except ImportError:                                         # pragma: no cover
    tomllib = None

# ==========================================================================
# STEP1 — netaddr is gone.
#
# The old code used netaddr for two things: validating IPs read from a target
# file, and expanding a CIDR range. The stdlib ipaddress module does both:
#   - ipaddress.ip_address(x) raises ValueError on anything that isn't an IP,
#     which replaces valid_ipv4 / valid_ipv6 (see _is_ip below).
#   - ipaddress.ip_network(cidr).hosts() yields the usable host addresses and,
#     unlike a raw iteration, already leaves out the network and broadcast
#     addresses, which is exactly what a sweep wants.
# One fewer third-party package, and nothing new to install.
# ==========================================================================

# The DB layer is optional so a broken or absent Site/ package doesn't stop a
# scan. (Site/__init__.py calls input() at import time, which is why importing
# it prompts you for a database name — worth fixing separately.)
try:
    from Site import add_share, add_file, add_dangerous
    DB_AVAILABLE = True
except Exception as exc:                                    # noqa: BLE001
    print(f"[!] Database disabled ({exc}); results will print only.")
    DB_AVAILABLE = False

# STEP3 — secrets go to their own table. Imported separately so an older
# Site/__init__.py without add_secret() disables only the secrets table rather
# than silently disabling every database write.
try:
    from Site import add_secret
    SECRETS_DB = DB_AVAILABLE
except Exception:                                           # noqa: BLE001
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


# ==========================================================================
# FIX 1 — Access masks are decomposed bit by bit.
#
# The old permis_dict was keyed by exact hex string, so a real-world ACE like
# 0x001301BF ("Modify") matched no entry and was silently discarded. Most
# genuine findings never made it to the report. Windows hands out *combined*
# masks; matching them whole only ever works by luck.
#
# The old table also had two typos: "0020000" (seven hex digits) could never
# match anything, and "00020019" appeared twice, so "Key Read" was silently
# overwritten by "Key Execute".
# ==========================================================================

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

# Extension matching alone can't see these, and they're usually the best find
# on a share.
INTERESTING_NAMES = {
    'web.config', 'app.config', 'unattend.xml', 'sysprep.inf', 'id_rsa',
    'id_dsa', 'id_ecdsa', 'id_ed25519', '.npmrc', '.git-credentials',
    'groups.xml', 'ntds.dit', 'shadow',
}
NAME_HINTS = ('passw', 'credential', 'secret', 'apikey', 'api_key', 'token')

SKIP_SHARES = ('ADMIN$', 'C$', 'IPC$', 'PRINT$', 'FAX$')
MAX_DEPTH = 12          # STEP1: also stops junction loops; a guess — tune later.

# STEP1 — directory names we never descend into.
#
# These are dependency and build trees: thousands of files, never the
# interesting find, and a big part of why a scan never finishes. Matched
# case-insensitively on the directory's own name, anywhere in the tree. This
# list is destined for the TOML config in step 2, so it can be edited mid-
# engagement without touching the code. STEP3 reuses it: nothing under an
# excluded directory is content-scanned either, because the walk never
# descends into it.
EXCLUDED_DIRS = frozenset({
    'node_modules', 'vendor', 'packages', 'obj', 'bin', '.git', 'winsxs',
})

# ==========================================================================
# STEP3 — content scanning gate.
#
# Content scanning must NOT reuse is_interesting(): that list is a human review
# queue and deliberately includes .bak, .sql, .vmdk and the like — files that
# are routinely multiple gigabytes. Opening those over SMB is exactly what we
# must not do. Instead we open only small, text-like files, decided entirely
# from metadata listPath already returned (entry.file_size), so the gate costs
# no extra round trips.
# ==========================================================================

# Text config, scripts and source — files whose *content* can hold a secret and
# that are cheap to read. Not .bak/.sql/.vmdk/.db (review-queue, often huge) and
# not binary key stores (.pfx/.p12). A guess at a useful set — tune per job.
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

# Credential patterns. Each entry is:
#   (name, compiled byte-regex, capture group with the value (0 = whole match),
#    label_only)
# label_only=True marks a match that is itself a non-sensitive indicator (the
# PEM header line); it is stored verbatim and no secret value is ever captured.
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

# Generic credential-keyword grep — opt-in via --grep-keywords, off by default.
#
# Much noisier than the targeted rules above: it matches a credential-ish word
# followed by an assignment and a value, so it also trips on ordinary config
# keys and variable names ("key: name", "login = true"). The project's aim is
# low false-positive noise, so this stays off unless you ask for it — when you
# would rather over-report than miss something.
#
# Guards that keep it from being pure noise: the keyword must not be preceded by
# a letter (so "compass", "monkey", "passage" don't match, but "db_password" and
# "admin_pw" still do), a required assignment ([:=]) with a value of at least
# 4 chars, and a skip-list for obvious non-secrets.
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


# ==========================================================================
# FIX 2 — Extensions are read from the file name, not the whole path.
#
# The old code did:  extension = '.' + file.split('.')[-1].lower()
# For "README" that produced ".readme". For "v1.2/data/archive" it produced
# ".2/data/archive". os.path.splitext on the base name does this properly.
# ==========================================================================

DEFAULT_RULES_FILE = "rules.toml"


def _lower_set(values):
    return frozenset(str(v).lower() for v in values)


def _compile_rules(entries, where):
    """
    Build the scanner's (name, regex, group, indicator) tuples from TOML.

    A rule that won't compile is reported and skipped rather than fatal: adding
    a client-specific pattern mid-engagement must never be able to kill a scan.
    """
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
    """
    STEP2 — override the built-in rule sets from a TOML file.

    Anything the file doesn't mention keeps its built-in value, so a partial
    config degrades to the defaults rather than to a scan that quietly finds
    nothing. Returns True if the file was read.
    """
    global DANGEROUS_EXTENSIONS, SENSITIVE_EXTENSIONS, ALL_EXTENSIONS
    global INTERESTING_NAMES, NAME_HINTS
    global READABLE_EXTS, READABLE_NAMES, MAX_READ_BYTES
    global EXCLUDED_DIRS, SIDS_DICT, DOMAIN_RIDS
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
    except Exception as exc:                                # noqa: BLE001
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


def is_interesting(full_path):
    base = os.path.basename(full_path.replace("\\", "/")).lower()
    if base in INTERESTING_NAMES:
        return True
    if any(hint in base for hint in NAME_HINTS):
        return True
    return os.path.splitext(base)[1] in ALL_EXTENSIONS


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
    """
    STEP1/STEP3 — runtime scan toggles, carried down into the walk.

    Later steps add their fields here rather than growing the argument list of
    every function the walk passes through.
    """
    check_all_files: bool = False
    content_scan: bool = False
    capture_secrets: bool = False
    grep_keywords: bool = False
    max_read_bytes: int = MAX_READ_BYTES


# ==========================================================================
# STEP3 — reading and scanning file content.
# ==========================================================================

def is_readable(filename):
    """Is this file one we're willing to open and scan? (name/extension only)."""
    base = filename.lower()
    if base in READABLE_NAMES:
        return True
    return os.path.splitext(base)[1] in READABLE_EXTS


def mask_secret(text):
    """A preview that proves what we found without storing the secret itself."""
    s = text.strip()
    n = len(s)
    if n <= 8:
        return "*" * n
    return f"{s[:4]}\u2026{s[-4:]} (len {n})"


def _record_secret(state, opts, share, rule, label, offset, secret_bytes, label_only):
    """Add one credential hit to the scan state, redacted unless capture is on."""
    text = secret_bytes.decode("utf-8", "replace")
    if label_only:
        preview = text.strip()
        stored_value = None                 # indicator only — nothing to capture
    else:
        preview = mask_secret(text)
        stored_value = text if opts.capture_secrets else None

    state.secrets.append({
        "rule": rule, "path": label, "offset": offset,
        "preview": preview, "value": stored_value,
    })
    # Never print the full value, even under --capture-secrets: console output
    # ends up in scrollback and logs.
    print(f"  {RED}[SECRET] {rule} {label}@{offset} \u2014 {preview}{END}")

    # Only the masked preview is persisted. --capture-secrets affects this
    # process's state, not the results database, so the database never becomes
    # a plaintext credential store.
    if SECRETS_DB:
        try:
            add_secret(label, rule, offset, preview, share)
        except Exception as exc:                            # noqa: BLE001
            print(f"  [!] DB write failed: {exc}")


def scan_file_content(connection, share, rel_path, size, label, opts, state):
    """
    Stream a file in ~1 MB chunks against a byte budget and regex each window
    for credential patterns. ~1 KB of the previous chunk is prepended to each
    new one so a match that straddles a boundary is still seen. Small and large
    files share this one path; the size cap is applied before we get here.
    """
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
        except Exception:                                   # noqa: BLE001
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
                _record_secret(state, opts, share, rule, label, abs_off, secret, label_only)

        offset += len(chunk)
        carry = window[-OVERLAP:] if len(window) > OVERLAP else window
        carry_start = offset - len(carry)


class ScanState:
    """
    FIX 3 — Per-host state.

    The old share_info class kept its instances in a class-level list
    (_share_classes) that was appended to but never cleared. After scanning
    host A, the loop over _share_classes on host B iterated A's shares *and*
    B's, and walked A's share names against B's connection. Every host after
    the first produced contaminated results.

    One ScanState per host means that can't happen.
    """

    def __init__(self, host, opts):
        self.host = host
        self.opts = opts
        self.shares = []
        self.interesting = []
        self.findings = []
        self.secrets = []        # STEP3: redacted credential hits


def check_permissions(connection, share, rel_path, is_dir, state, label, interesting):
    """
    FIX 4 — Only *allow* ACEs are reported.

    The old loop walked file.dacl.aces without checking ace.type, so an
    explicit DENY for Everyone was reported as though Everyone had been
    granted those rights — a false positive on exactly the configuration
    that's correct. ACE_TYPE_ACCESS_ALLOWED was already imported at the top
    of the original file; it was just never used.

    Inherit-only ACEs are skipped too: they're templates for child objects
    and don't govern the object they're attached to.
    """
    try:
        info = connection.getSecurity(share, rel_path or "/")
    except Exception:                                       # noqa: BLE001
        return                                              # unreadable ACL is normal

    if not info or not info.dacl:
        return

    # A Windows DACL routinely holds several ACEs for the same trustee that
    # differ only in their inheritance flags (object-inherit, container-
    # inherit, inherited). describe_mask() collapses them all to the same
    # wording, so without this they land in the report as identical rows.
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
        print(f"  {colour}[{severity}] {label} — {rights} to {who}{END}")

        state.findings.append((label, who, rights, severity))
        if DB_AVAILABLE:
            try:
                add_dangerous(label, f"{rights} ({who})", share)
            except Exception as exc:                        # noqa: BLE001
                print(f"  [!] DB write failed: {exc}")


def walk_share(connection, share, state):
    """
    FIX 5 — The walk now reaches the whole share.

    In the old list_files, `sub_dir = []` was declared *inside* the
    `for p in class_instance.dirs` loop, but the `for sub in sub_dir:`
    that recursed into them sat *outside* that loop. So sub_dir only ever
    held the last top-level directory's children, and everything below every
    other top-level directory went unvisited. On a share with ten folders,
    nine were silently skipped below the first level.

    This is now an iterative breadth-first walk, with a depth limit and a
    record of where it's been so a junction pointing at a parent can't loop
    forever.

    STEP1 — two performance changes live in the loop below:
      * Excluded directories (EXCLUDED_DIRS) are not descended into at all.
      * The ACL read (getSecurity, ~3 SMB round trips) is only done for
        directories and name-matched files. --check-all-files turns it back
        on for every file, which is the old behaviour and is slow.

    STEP3 — content scanning (opt-in) happens here too, gated on file size and
    a readable-extension set so it never opens the big review-queue files.
    """
    opts = state.opts
    queue = [("", 0)]
    visited = {""}

    while queue:
        rel_dir, depth = queue.pop(0)
        display = rel_dir or "/"
        print(f"\n{YELLOW}Listing {share}{display}{END}")
        print("--------------------------------")

        try:
            entries = connection.listPath(share, rel_dir or "/")
        except Exception as exc:                            # noqa: BLE001
            # An unreadable subdirectory is normal — often it's the very
            # thing being audited. Carry on rather than abandoning the share.
            print(f"  {RED}cannot list {display}: {exc}{END}")
            continue

        for entry in entries:
            if entry.filename in (".", ".."):
                continue

            rel_path = f"{rel_dir}/{entry.filename}" if rel_dir else entry.filename
            label = f"\\\\{state.host}\\{share}\\{rel_path}"

            # STEP1: skip whole dependency/build subtrees. Nothing below an
            # excluded directory is listed, ACL-checked, scanned or recursed.
            if entry.isDirectory and entry.filename.lower() in EXCLUDED_DIRS:
                print(f"  {'DIR '} {rel_path}  (skipped — excluded directory)")
                continue

            interesting = is_interesting(rel_path)
            if interesting:
                print(f"  {GREEN}{'DIR ' if entry.isDirectory else 'FILE'} {rel_path}{END}")
                state.interesting.append(label)
                if DB_AVAILABLE:
                    try:
                        add_file(label, share)
                    except Exception as exc:                # noqa: BLE001
                        print(f"  [!] DB write failed: {exc}")
            else:
                print(f"  {'DIR ' if entry.isDirectory else 'FILE'} {rel_path}")

            # STEP1: read the ACL only where it earns its three round trips —
            # every directory, every name-matched file, and (opt-in) every
            # file. The old code read it for every single entry, which is what
            # made a 100k-file share unscannable.
            if entry.isDirectory or interesting or opts.check_all_files:
                check_permissions(connection, share, rel_path, entry.isDirectory, state, label, interesting)

            # STEP3: content-scan small, text-like files when enabled. The gate
            # is decided from metadata (entry.file_size), so a file too big or
            # of the wrong type costs us nothing — we never open it.
            if opts.content_scan and not entry.isDirectory:
                size = getattr(entry, "file_size", 0) or 0
                if 0 < size <= opts.max_read_bytes and is_readable(entry.filename):
                    scan_file_content(connection, share, rel_path, size, label, opts, state)

            if entry.isDirectory:
                key = rel_path.lower()
                if key not in visited and depth + 1 < MAX_DEPTH:
                    visited.add(key)
                    queue.append((rel_path, depth + 1))


def list_shares(connection, state):
    """Return the names of the shares worth walking."""
    try:
        shares = connection.listShares()
    except Exception as exc:                                # noqa: BLE001
        print(f"{RED}Failed to list shares: {exc}{END}")
        return []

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
            except Exception as exc:                        # noqa: BLE001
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
        connection = SMBConnection(username, password, 'Client', host, is_direct_tcp=True)
        connection.connect(host, 445)
    except Exception as exc:                                # noqa: BLE001
        print(f"{RED}Failed to connect to {host}: {exc}{END}")
        return state

    try:
        name = NetBIOS().queryIPForName(host, timeout=1)
        if name:
            print(f"Connected to - {YELLOW}{name[0] if isinstance(name, list) else name}{END}")
    except Exception:                                       # noqa: BLE001
        pass

    try:
        shares = [only_share] if only_share else list_shares(connection, state)
        if only_share:
            state.shares.append(only_share)
        for share in shares:
            walk_share(connection, share, state)
        summarise(state)
    except Exception as exc:                                # noqa: BLE001
        # The error is printed. The original caught it, bound it to `e`, and
        # then commented out the only line that used `e`.
        print(f"{RED}Error scanning {host}: {exc}{END}")
    finally:
        try:
            connection.close()
        except Exception:                                   # noqa: BLE001
            pass

    return state


def smb_is_open(ip, timeout=1):
    """
    FIX 6 — One socket per port.

    The old sweep called connect_ex twice on the *same* socket. A socket
    can't be reused after a connection attempt, so the port-139 result was
    meaningless.
    """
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
    """STEP1: replaces netaddr.valid_ipv4 / valid_ipv6."""
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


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
    # STEP2: detection rules live in a TOML file so they can be tuned between
    # engagements without editing code.
    parser.add_argument('--rules', dest='rules', default=None,
                        help=f'TOML rules file to load (default: {DEFAULT_RULES_FILE} '
                             f'beside this script, if present). Values in the file '
                             f'override the built-in rules; command-line flags '
                             f'override the file.')
    # STEP1: opt-in to the slow, thorough behaviour — read the ACL of every
    # file, not just directories and name-matched files.
    parser.add_argument('-A', '--check-all-files', dest='check_all_files', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Read the ACL of every file, not just directories and '
                             'name-matched files. Thorough, but slow on large shares.')
    # STEP3: content scanning for credentials.
    parser.add_argument('--content-scan', dest='content_scan', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Open small text-like files and scan their content for '
                             'credential patterns. Off by default: opening many files '
                             'changes the detection profile and can look like exfil '
                             'tooling to DLP/EDR.')
    parser.add_argument('--capture-secrets', dest='capture_secrets', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Store the full matched secret, not just a masked preview. '
                             'Off by default so results never become a plaintext '
                             'credential store.')
    parser.add_argument('--grep-keywords', dest='grep_keywords', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Also grep for generic credential keywords (pass, pwd, pw, '
                             'key, token, secret, login, creds...) assigned to a value. '
                             'Noisy — trips on config keys and variable names. Needs '
                             '--content-scan.')
    # Default is None, not MAX_READ_BYTES: argparse builds its defaults before
    # the rules file is read, so capturing the constant here would let the
    # built-in value silently win over readable.max_bytes in the TOML.
    parser.add_argument('--max-read-size', dest='max_read_size', type=int, default=None,
                        help='Largest file to content-scan, in bytes. Overrides '
                             'readable.max_bytes in the rules file; both default '
                             'to 2 MB.')
    args = parser.parse_args()

    # STEP2 — precedence is: command-line flag > rules file > built-in default.
    # An explicit --rules that can't be read is fatal; a missing default
    # rules.toml just means the built-in rules are used.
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
        capture_secrets=args.capture_secrets,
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
    if args.capture_secrets and not args.content_scan:
        print(f"{YELLOW}[*] --capture-secrets has no effect without --content-scan.{END}")
    if args.grep_keywords and not args.content_scan:
        print(f"{YELLOW}[*] --grep-keywords has no effect without --content-scan.{END}")
    elif args.grep_keywords:
        print(f"{YELLOW}[*] --grep-keywords: generic keyword grep is heuristic and will "
              f"raise false positives on config keys and variable names.{END}")
    if args.capture_secrets:
        print(f"{YELLOW}[*] --capture-secrets: full secret values will be stored "
              f"unredacted. Protect the results accordingly.{END}")

    if args.ip:
        targets = [args.ip]
    elif args.target:
        targets = [h for h in read_target(args.target) if _is_ip(h)]
    elif args.range:
        print("Sweeping for SMB...")
        # STEP1: stdlib ipaddress in place of netaddr. strict=False tolerates a
        # range written with host bits set (e.g. 10.0.0.5/24); .hosts() yields
        # the usable addresses, already excluding network and broadcast.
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


if __name__ == "__main__":
    main()