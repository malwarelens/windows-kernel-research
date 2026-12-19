# Windows Kernel Research

Root-cause analyses and detection notes for **publicly disclosed, already-patched**
Windows kernel vulnerabilities, with verification-only proof-of-concept triggers.

## Positioning

This repository is a **defensive research** project:

- **Root-cause analysis first.** Each entry explains *why* the bug happens, what
  state the kernel got wrong, and how the vendor patch changes that logic.
- **Detection-oriented.** Every analysis ships with a detection & mitigation
  section: what a defender can observe (behavioral traits, Sysmon/ETW/EDR
  telemetry) and what actually stops the bug class.
- **Verification PoCs only.** PoC code in this repo exists solely to prove, on
  your own test VM, that the vulnerable code path is reachable (expected
  outcome: a bugcheck or an API anomaly on an unpatched build, nothing on a
  patched build).

## Scope and hard rules

- **Patched CVEs only.** No 0-days, no embargoed issues, nothing without a
  vendor fix available.
- **No weaponization.** No privilege-escalation payloads, no token stealing,
  no mitigation bypasses (no KASLR/HVCI/CFG bypass helpers), no exploit
  reliability work, no delivery mechanisms. If a write-up needs to mention an
  exploitation primitive, it is described at the concept level only — the same
  level already published by vendor and research-team analyses.
- **Test VMs only.** Trigger code is written to be run in a disposable,
  snapshotted virtual machine that you own. It may crash the machine by
  design; that is the signal it is meant to produce.

## Layout

| Path | Contents |
|---|---|
| `analyses/<CVE-ID>/analysis.md` | Root-cause analysis, patch notes, trigger conditions, detection & mitigation |
| `analyses/<CVE-ID>/poc/` | Verification-only trigger code + build/run notes |
| `kernel-notes/` | Background notes on kernel subsystems (win32k, callbacks, desktop heap, …) |
| `detection/` | Standalone detection ideas and telemetry notes (growing collection) |
| `scripts/` | Repository self-check tooling (see below) |

## Repository self-check

`scripts/check_consistency.py` (stdlib-only Python 3) verifies the
invariants above: every `analyses/` entry is listed once in the index
below, in a table row naming the same CVE as the link it carries, the
same CWE class(es) as the entry's metadata "漏洞类型" row, and the
same driver file as the entry's metadata "受影响组件" row,
every analysis carries the standard sections, each with
content (not just a header) and in their standard order — and the detection & mitigation
section naming at least one defender telemetry source (Sysmon /
ETW / EDR), and the affected-versions section naming at least
one affected Windows version, a concrete fixed build number, and a KB number, with every
fixed build paired with the KB that delivers it — and a title
naming its own CVE ID, and a metadata
table naming its own CVE ID with the standard metadata rows filled
in and in their standard order — the severity row naming a CVSS score in the 0.0–10.0 range (the
"CVSS 3.1" version token alone does not count) and the fix-date row
naming a real calendar date that is not in the future — every analysis cites at least one
external link in its references section, no Markdown file in the
repository citing a plaintext-HTTP link, anchored to both the vendor
advisory (microsoft.com) and the NVD entry (nvd.nist.gov) for its
own CVE ID, with every NVD record link in the section naming that
same CVE ID, and every MSRC advisory link in the section naming
that same CVE ID, and every KEV catalog link in the section naming
that same CVE ID, and, where the metadata says the entry is CISA
KEV-listed, a KEV catalog link for that same CVE ID, every entry ships its PoC
README + trigger source with a documented mingw-w64 build command
that names trigger.c — run against trigger.c whenever that compiler
is available — the PoC README naming its own CVE ID, no trigger
source using a weaponization primitive (token/privilege APIs,
cross-process injection, or executable shellcode memory —
comments and string literals excluded, so the header disclaimers
do not trip it), and the
standard PoC README sections
(what it does / does not do, expected behaviour, build, run, risk
notice) in their standard order, every `detection/` entry is listed once
in that directory's index, links to at least one published analysis,
names at least one defender telemetry source (Sysmon / ETW / EDR),
and states its verification status (untested observations labelled
「推测/待验证」),
every `kernel-notes/` entry is listed once
in the supporting-notes list below and links to at least one published
analysis, and every relative Markdown link
resolves, with every in-page anchor naming a heading that exists
in its target file, no Markdown file repeats a top-level heading,
and every Markdown file carries exactly one top-level (`# `) title
as its first line.

```bash
python3 scripts/check_consistency.py   # exit 0 = consistent, 1 = drift found
```

## Index

| CVE | Component | Class | Entry |
|---|---|---|---|
| CVE-2021-1732 | win32kfull.sys (`xxxCreateWindowEx`) | Window-type / field-semantics confusion across a user-mode callback → OOB write in the kernel desktop heap (CWE-787) | [analysis](analyses/CVE-2021-1732/analysis.md) |
| CVE-2022-21882 | win32kfull.sys (kernel window procedures invoking `xxxClientAllocWindowClassExtraBytes`) | Same confusion reached via non-creation (message) paths — patch bypass of CVE-2021-1732 (CWE-787) | [analysis](analyses/CVE-2022-21882/analysis.md) |
| CVE-2023-29336 | win32kfull.sys (menu item handling paths) | Use-after-free (CWE-416): the window object is locked but the nested menu object is not, so the menu can be freed mid-operation | [analysis](analyses/CVE-2023-29336/analysis.md) |
| CVE-2023-28252 | clfs.sys (base log file `.BLF` metadata parsing) | Validation asymmetry + swallowed encode error + unvalidated shadow-record fallback → out-of-bounds write (CWE-122 / CWE-787) | [analysis](analyses/CVE-2023-28252/analysis.md) |

Supporting notes:

- [win32k user-mode callbacks](kernel-notes/win32k-user-callbacks.md) — why the
  callback mechanism is a recurring source of kernel bugs.

## Disclaimer

All material is provided for security research and defensive purposes only,
based exclusively on information that is already public (vendor advisories and
published research). Running any code from this repository against systems you
do not own or do not have explicit authorization to test may be illegal. The
authors assume no liability for misuse or for damage caused by trigger code —
use a snapshotted VM.
