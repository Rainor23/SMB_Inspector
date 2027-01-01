# Roadmap

Where SMB Inspector is and where it's going. Checked items are in the code;
the rest are ordered roughly by effort and value.

---

## Done

- [x] Scan single hosts, host files and CIDR ranges (with an SMB sweep)
- [x] Flag interesting files by extension and filename
- [x] Report weak file and folder permissions (allow-ACEs to untrusted SIDs)
- [x] Correct ACL handling — ignore deny rules and inherit-only rules
- [x] Decompose access masks bit by bit (not exact-hex lookup)
- [x] Store results in SQLite rather than flat text files
- [x] HTML dashboard, grouped by share, ranked by severity
- [x] Detection rules in a TOML config, tunable between scans
- [x] Content scanning for credentials (targeted rules + optional keyword grep)
- [x] Redact all stored secrets — nothing written contains a usable credential
- [x] Anonymous / null-session support
- [x] Share-name probing when enumeration is restricted (RestrictAnonymous)
- [x] Distinguish directories from files in the DB, console and dashboard
- [x] Match `.env`-style dotfiles (were slipping both gates)
- [x] Content-scan `id_rsa` and other SSH key filenames
- [x] Normalise path separators in output and storage
- [x] `--serve` to launch the dashboard after a scan

---

## Next up (quick wins)

- [ ] **`--include-admin` flag.** `ADMIN$`, `C$`, `IPC$` etc. are skipped with
      no override. Sensible default, but sometimes you mean it (e.g. HTB boxes
      where `ADMIN$` is the only reachable share). Two lines.
- [ ] **Wire up `-v` / `--verbose`, or remove it.** Currently declared but never
      read. The real need behind it: there's no quiet mode, so a large share
      buries findings in per-file noise. Preferred fix — default to printing
      only findings; `-v` restores the full listing *and* logs each content read
      (`scanning <path> (<size>)`) so you can see when something large is pulled.
- [ ] **Reconcile `.vmdk` (and any other) drift** between `rules.toml` and the
      built-in defaults in the code, so running without a rules file flags the
      same set.
- [ ] **Cross-rule secret de-duplication.** The same value can match two rules
      at the same byte offset (e.g. `.npmrc password` and `credential keyword`),
      producing duplicate rows. Dedupe on offset across rules, not just within.
- [ ] **Grow the keyword-grep skip list.** It trips on obvious non-secrets like
      `New-Object` and bare punctuation values — a few more exclusions would cut
      the noise.
- [ ] **Retake the console screenshot** in the README (predates severity colours
      and the `[SECRET]` lines).

---

## Needs a decision

- [ ] **`--db` flag instead of the startup prompt.** `Site/__init__.py` reads the
      database name from `input()` at import, which blocks any unattended run
      (the scanner imports `Site`). Suggested: a `--db` flag that falls back to
      the prompt, preserving current behaviour while unblocking scheduling.
- [ ] **Scan runs.** No concept of a run yet, so scanning into the same database
      appends everything again (the source of duplicate findings). Stamp rows
      with a run id; show one run at a time. Prerequisite for comparison below.

---

## Planned (bigger)

- [ ] **Compare runs over time** — "14 new exposures since last month, 9 fixed".
      The highest-value feature for the defensive side; nothing in the offensive
      tooling space does it well. Needs scan runs first.
- [ ] **Concurrent host scanning** — hosts run one at a time today. The workload
      is network-bound, so threads help despite the GIL.
- [ ] **Kerberos authentication** — NTLM only at present; NTLM-restricted
      environments can't be scanned.
- [ ] **DFS awareness** — shares behind a DFS namespace are scanned per replica,
      so the same files report multiple times. And share permissions are
      per-server, not replicated, so one replica can be open while others are
      locked — the misconfiguration often lives in the divergence.
- [ ] **De-duplicate findings across replicas** — identity by path + size +
      mtime (free from metadata); report once, record every location, and treat
      differing ACLs between copies as a finding in their own right.
- [ ] **Port to Go** — for a single static binary with no Python dependency
      chain, which is what makes it installable by someone who won't set up a
      venv. (Distribution is the argument, not fewer dependencies.)

---

## Testing

- [ ] **Samba lab with real, broken ACLs.** The content-scan and interesting
      paths are covered by the fake-share fixtures, but a lab SMB server exposes
      no Windows DACLs, so the *permission* analysis has no live test. A Samba
      share with deliberately weak ACLs would exercise that path against real
      security descriptors — the one part the current fixtures can't cover.