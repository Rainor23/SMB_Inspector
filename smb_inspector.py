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
import ipaddress
import os
import socket
from dataclasses import dataclass

# ==========================================================================
# netaddr is gone.
#
# The old code used netaddr for two things: validating IPs read from a target
# file, and expanding a CIDR range. The stdlib ipaddress module does both:
#   - ipaddress.ip_address(x) raises ValueError on anything that isn't an IP,
#     which replaces valid_ipv4 / valid_ipv6 (see _is_ip below).
#   - ipaddress.ip_network(cidr).hosts() yields the usable host addresses and,
#     unlike a raw iteration, already leaves out the network and broadcast
#     addresses, which is exactly what a sweep wants.
# ==========================================================================

try:
    from Site import add_share, add_file, add_dangerous
    DB_AVAILABLE = True
except Exception as exc:                                    # noqa: BLE001
    print(f"[!] Database disabled ({exc}); results will print only.")
    DB_AVAILABLE = False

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


def severity_of(mask):
    """Rank a finding so the important ones are findable in the output."""
    if grants_takeover(mask):
        return "CRITICAL"
    if grants_write(mask):
        return "HIGH"
    if mask & READ_BITS:
        return "MEDIUM"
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
# engagement without touching the code.
EXCLUDED_DIRS = frozenset({
    'node_modules', 'vendor', 'packages', 'obj', 'bin', '.git', 'winsxs',
})


@dataclass
class ScanOptions:
    """
    STEP1 — runtime scan toggles, carried down into the walk.

    Just one knob for now. Later steps (size caps, content scanning, rate
    limiting) add their fields here rather than growing the argument list of
    every function that the walk passes through.
    """
    check_all_files: bool = False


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


def check_permissions(connection, share, rel_path, is_dir, state, label):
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

    for ace in info.dacl.aces:
        if ace.type not in ALLOWED_ACE_TYPES:
            continue
        if ace.flags & INHERIT_ONLY_ACE:
            continue

        who = sid_name(ace.sid)
        if who is None:
            continue

        severity = severity_of(ace.mask)
        if severity is None:
            continue

        rights = describe_mask(ace.mask, is_dir)
        colour = RED if severity in ("CRITICAL", "HIGH") else YELLOW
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
    """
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
            # excluded directory is listed, ACL-checked or recursed into.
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
            if entry.isDirectory or interesting or state.opts.check_all_files:
                check_permissions(connection, share, rel_path, entry.isDirectory, state, label)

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
          f"Findings: {len(state.findings)}")

    for level in ("CRITICAL", "HIGH", "MEDIUM"):
        hits = [f for f in state.findings if f[3] == level]
        if hits:
            print(f"\n{RED if level != 'MEDIUM' else YELLOW}{level} ({len(hits)}){END}")
            for label, who, rights, _ in hits:
                print(f"  {label} — {rights} to {who}")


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
    # STEP1: opt-in to the slow, thorough behaviour — read the ACL of every
    # file, not just directories and name-matched files.
    parser.add_argument('-A', '--check-all-files', dest='check_all_files', default=False,
                        action=argparse.BooleanOptionalAction,
                        help='Read the ACL of every file, not just directories and '
                             'name-matched files. Thorough, but slow on large shares.')
    args = parser.parse_args()

    password = hidden_pass() if args.hidden else args.password
    opts = ScanOptions(check_all_files=args.check_all_files)
    print(header)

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