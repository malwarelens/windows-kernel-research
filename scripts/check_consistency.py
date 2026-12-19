#!/usr/bin/env python3
r"""Repository consistency self-check for windows-kernel-research.

Stdlib-only. Verifies the invariants the README promises, so a new
analysis entry cannot silently drift from the layout:

1. Every ``analyses/<CVE-ID>/`` directory is listed exactly once in the
   README index, with a link to its ``analysis.md``, and the table
   row carrying that link names the same CVE ID in its first cell:
   a row labelled with one CVE but linking to another entry's
   analysis would otherwise pass the exactly-once count check.
2. Every ``analysis.md`` carries the standard sections (affected
   versions, background, root cause, patch notes, trigger conditions,
   detection & mitigation, references), each with non-empty content,
   and a metadata table whose CVE ID matches its directory name.
3. Every entry ships ``poc/README.md`` and ``poc/trigger.c``; the
   trigger source names its CVE ID in its header comment, the PoC
   README documents a mingw-w64 build command line that actually
   compiles ``trigger.c`` (a mere prose mention of mingw is not
   enough), and the PoC README carries the standard sections (what
   it does / does not do, expected behaviour, build, run, risk
   notice), each with non-empty content.
4. Every relative Markdown link in the repository resolves to an
   existing file or directory.
5. Every ``detection/*.md`` entry (other than the directory's own
   ``README.md``) is listed exactly once in the ``## 已有条目``
   section of ``detection/README.md``, and that section lists no
   entry that has no file.
6. Every ``kernel-notes/*.md`` entry is listed exactly once in the
   "Supporting notes" list of the README ``## Index`` section, and
   that list names no entry that has no file.
7. Every ``analysis.md`` cites at least one external (http/https)
   link in its ``## 参考来源`` (references) section, backing the
   repository's stance that all material is based on already-public
   information.
8. Every ``analysis.md`` metadata table carries the standard rows
   shared by all entries (vendor title, affected component, bug
   class, severity, finder/reporter, in-the-wild status, fix date
   and exploitation prerequisite), each with a non-empty value, so
   a new entry cannot silently drop a field readers rely on. The
   trailing relation row (e.g. "前篇" / "与前篇的关系") is
   entry-specific and is deliberately not standardised here.
9. Every standard section in ``analysis.md`` and ``poc/README.md``
   (including the background section, whose title varies) carries
   non-empty content, so a header-only entry cannot pass the
   section-presence checks above.
10. No Markdown file repeats a top-level (``## ``) heading: the
    section-body map used by the checks above is keyed by heading,
    so a duplicated heading would silently discard the first
    section's body and let a broken document pass.
11. When the mingw-w64 compiler named by a PoC README's build command
    is available, that command is actually run against the entry's
    ``trigger.c`` in a temporary directory: a command line that merely
    names ``trigger.c`` would otherwise pass check 3 while a wrong
    library flag or a broken source file silently broke the build.
    When the compiler is not available (the Visual Studio build is
    the documented alternative), the compile step is skipped rather
    than failing the whole check.
12. The metadata table's severity row names a CVSS score and its fix
    date row names a concrete calendar date (``YYYY 年 M 月 D 日``):
    check 8 only requires those rows to be non-empty, so a severity
    written as prose ("high") or a fix date written as a vague
    month would otherwise pass while readers lose the two fields
    they most often compare across entries.
13. The CWE class(es) named in a README index row match the CWE(s)
    in that entry's metadata "漏洞类型" row: the index is the
    first thing a reader scans, so a row claiming CWE-416 while the
    analysis says CWE-787 (or a dual-portrait entry dropping one
    side) would mislead before the reader ever opens the analysis.
    Both sides must name at least one CWE and the two sets must be
    equal.
14. The CVSS score named by the metadata severity row is a real
    score in the 0.0-10.0 range, and the fix date is a real calendar
    date: check 12's patterns would otherwise accept a severity
    that only repeats the "CVSS 3.1" version token (the version
    number itself matches ``\d+\.\d+``) or a date such as
    2023 年 2 月 30 日.
15. The driver filename (``*.sys``) named by a README index row's
    Component cell appears in that entry's metadata "受影响组件"
    row: the index is the first thing a reader scans, so a row
    claiming clfs.sys while the analysis says win32kfull.sys would
    mislead before the reader ever opens the analysis. Both sides
    name the driver in free prose, so only the ``.sys`` filename(s)
    are compared, case-insensitively, and every driver the index
    claims must be asserted by the analysis.
16. The ``## 参考来源`` (references) section of every analysis
    anchors to both the vendor advisory (a microsoft.com link)
    and the NVD entry (an nvd.nist.gov link): check 7 only
    requires one external link anywhere in the section, so an
    entry could otherwise pass while citing neither of the two
    sources every patched-CVE write-up in this repo is built on.
17. The vendor-advisory and NVD links that anchor an entry's
    references actually name that entry's own CVE ID (case-
    insensitive): check 16 only verifies the domains, so a link
    to the vendor or NVD homepage — or to another CVE's record —
    would otherwise pass while the entry cites no advisory or
    record for the vulnerability it describes.
18. The PoC README names its own CVE ID: check 3 verifies the
    trigger source header and the build command, so a PoC README
    copied from another entry would otherwise pass every section
    check while describing the wrong vulnerability. (A PoC README
    may legitimately also name a predecessor CVE — CVE-2022-21882
    cites CVE-2021-1732 as the bug it bypasses — so only the own
    ID is required, not the absence of others.)
19. Every ``detection/*.md`` entry (other than the directory's own
    ``README.md``) links to at least one published analysis: the
    detection directory's README describes its entries as
    detection notes accompanying this repository's vulnerability
    analyses, so an entry naming no analysis would be generic
    advice disconnected from the repo. Only links to existing
    entries count; a link to an analysis that does not exist is
    already caught by check 4.
20. Every ``analysis.md`` names at least one defender telemetry
    source (Sysmon, ETW or EDR) in its ``## 检测与缓解``
    (detection & mitigation) section: the README positions every
    detection section as telling a defender what can be observed
    (behavioral traits, Sysmon/ETW/EDR telemetry), so a section
    that names no telemetry source at all would leave a reader
    with prose and no place to look. Check 9 only requires the
    section to be non-empty.
21. Every ``detection/*.md`` entry (other than the directory's own
    ``README.md``) names at least one defender telemetry source
    (Sysmon, ETW or EDR): the detection directory's README
    describes its entries as detection notes with "Sysmon / ETW /
    EDR 可观测点", so an entry naming no telemetry source at all
    would be generic advice with no place for a defender to look.
    Check 19 only requires the entry to link to an analysis.
22. Every ``analysis.md`` names at least one affected Windows
    version in its ``## 受影响版本`` (affected versions) section:
    the section exists to list the affected versions (per the NVD
    CPE list the entries cite), so a section that names no Windows
    version at all would leave a reader with prose and no way to
    tell whether their build is affected. Check 9 only requires
    the section to be non-empty.
23. Every NVD vulnerability-detail link (``nvd.nist.gov/vuln/detail/``)
    in an entry's ``## 参考来源`` (references) section names that
    entry's own CVE ID: check 17 only requires at least one NVD link
    to name the entry's CVE, so a second NVD link pasted from another
    entry — the classic copy-paste slip when a new analysis is drafted
    from an old one — would otherwise pass while sending a reader to
    the wrong record. NVD detail URLs are per-CVE by construction, so
    a detail link naming any other CVE is always wrong here; other
    NVD URLs (e.g. a search page) are not record links and are left
    alone.
24. Every MSRC advisory link (``msrc.microsoft.com/update-guide/
    vulnerability/`` or ``portal.msrc.microsoft.com/.../security-
    guidance/advisory/``) in an entry's ``## 参考来源`` (references)
    section names that entry's own CVE ID: check 17 only requires
    at least one microsoft.com link to name the entry's CVE, so a
    second advisory link pasted from another entry — the same
    copy-paste slip check 23 closed for NVD record links — would
    otherwise pass while sending a reader to the wrong advisory.
    MSRC advisory URLs are per-CVE by construction, so an advisory
    link naming any other CVE is always wrong here; other
    microsoft.com URLs (e.g. a learn.microsoft.com driver doc) are
    not advisory links and are left alone.
25. Every ``kernel-notes/*.md`` entry links to at least one
    published analysis: the note describes itself as background for
    this repository's vulnerability analyses, so a note naming no
    analysis would be background disconnected from the repo — the
    same rationale as check 19 for detection entries, applied to
    the other supporting-notes directory. Only links to existing
    entries count; a link to an analysis that does not exist is
    already caught by check 4.
26. No ``poc/trigger.c`` uses a weaponization primitive: token or
    privilege APIs (``OpenProcessToken``, ``AdjustTokenPrivileges``,
    ``DuplicateToken``, ...), cross-process injection APIs
    (``WriteProcessMemory``, ``CreateRemoteThread``,
    ``VirtualAllocEx``, ...), or executable shellcode memory
    (``PAGE_EXECUTE_*`` protection constants, a ``shellcode``
    buffer). The README's hard rules forbid payload machinery — a
    trigger only has to reach the vulnerable code path in its own
    process — but nothing enforced that, so a snippet copied from
    a public exploit could land in a trigger unnoticed. Comments
    and string literals are stripped before scanning: every
    trigger header disclaims these very primitives in prose ("no
    token stealing ..."), and that disclaimer must not trip the
    check it motivated.
27. The metadata table's fix date is not in the future: check 14
    only verifies the date exists, so a date such as 2027 年 1 月
    13 日 would otherwise pass while the entry claims a fix that
    has not happened yet — contradicting the repository's
    "patched CVEs only" scope. A fix date must be on or before
    today.
28. Every ``analysis.md`` names at least one fixed build number in
    its ``## 受影响版本`` (affected versions) section: the section
    exists to give a reader a patch-compliance baseline, so a
    section naming only version names ("Windows 10 1803 / 1809 /
    ...") would leave a reader with no build to compare against.
    Check 22 only requires a version name.
29. Every ``analysis.md`` names at least one KB (knowledge base)
    article number in its ``## 受影响版本`` section: a fixed build
    alone tells a reader which build is patched, but not which
    update to install — the KB number is the identifier Windows
    Update, WSUS, and the Microsoft Update Catalog all key on.
    Three of the four entries already carried KB numbers next to
    their fixed builds; CVE-2022-21882 was the exception, so this
    check also closes that gap rather than merely guarding it.
30. Every ``analysis.md`` whose metadata "在野利用" (in-the-wild)
    row states the entry was added to CISA's Known Exploited
    Vulnerabilities catalog links that catalog entry in its
    ``## 参考来源`` (references) section: check 17 only anchors
    the references to the vendor advisory and the NVD record, so
    an entry claiming a KEV listing could otherwise pass while
    citing no KEV record at all — the claim would rest on the
    NVD bullet's passing mention of "KEV 收录信息" instead of
    the catalog entry itself. The KEV catalog URL is per-CVE by
    construction (``/known-exploited-vulnerabilities-catalog?
    field_cve=CVE-YYYY-NNNNN``), so the link must name the
    entry's own CVE ID. Entries whose "在野利用" row does not
    claim a KEV listing are left alone; CVE-2021-1732 was the
    exception, so this check also closes that gap rather than
    merely guarding it.
31. Every ``analysis.md`` names its own CVE ID in its ``# `` title
    line: check 2 only requires the CVE ID to appear somewhere
    before the first ``## `` section, and both the title and the
    metadata table live there, so a title copied from another
    entry — naming the wrong CVE in the most prominent line of
    the document — would otherwise pass while the reader's first
    impression is wrong. (A title may legitimately also name a
    predecessor CVE — CVE-2022-21882 cites CVE-2021-1732 as the
    patch it bypasses — so only the own ID is required, not the
    absence of others, same as check 18.)
32. Every CISA KEV catalog link
    (``cisa.gov/known-exploited-vulnerabilities-catalog``) in an
    entry's ``## 参考来源`` (references) section names that
    entry's own CVE ID: check 30 only requires at least one KEV
    link to name the entry's CVE, so a second KEV link pasted
    from another entry — the same copy-paste slip checks 23 and
    24 closed for NVD record and MSRC advisory links — would
    otherwise pass while sending a reader to the wrong catalog
    entry. KEV catalog URLs are per-CVE by construction
    (``?field_cve=CVE-YYYY-NNNNN``), so every such link must
    carry this entry's own CVE ID (case-insensitive). A missing
    references section or no KEV link at all is already reported
    by checks 7 and 30 and is not double-reported here.
33. Every fixed build number named in an entry's ``## 受影响版本``
    (affected versions) section is paired with a KB number in the
    same list item: check 28 only requires at least one fixed
    build in the section and check 29 only requires at least one
    KB anywhere in the section, so a build listed without its KB
    — the two Windows Server 2008 lines in CVE-2023-29336 named
    a fixed build and no update to install — would otherwise
    pass while a reader has a build to compare against but no
    update to install. A list item naming more builds than KBs
    is reported; prose outside the list is left alone.
34. Every ``detection/*.md`` entry (other than the directory's own
    ``README.md``) states its verification status explicitly,
    with the ``「推测/待验证」`` label for untested observations
    or a ``已验证`` statement for tested ones: the detection
    directory's README promises that untested observations are
    explicitly labelled ``「推测/待验证」``, so an entry whose
    preamble only says its points were not verified in a real
    EDR / ETW environment — without carrying the promised label
    — would otherwise pass while a reader cannot tell at a
    glance which observations are speculation and which were
    measured. ``win32k-callback-abuse.md`` was the exception, so
    this check also closes that gap rather than merely guarding
    it.
35. Every in-page anchor (``#...``) on a relative Markdown link
    names a heading that actually exists in the target file:
    check 4 strips the anchor and only verifies the file, so a
    link to ``analysis.md#检测与缓解`` with a mistyped or
    renamed section would otherwise pass while GitHub renders a
    jump to nowhere. Anchors are matched against the target's
    headings using GitHub's slug rules (lowercased, punctuation
    stripped, spaces become hyphens); a same-file ``#...`` link
    is checked against its own file, and a link to a missing
    file or a non-Markdown target is left to check 4.
36. Every external link in any Markdown file uses ``https://``:
    checks 7 and 16-17 accept ``http://`` links, so a plaintext
    reference — the NVD link in CVE-2023-29336 was the exception —
    would otherwise pass while sending a reader over an
    unauthenticated channel to a source every other entry cites
    over HTTPS, and some hosts now refuse or redirect plain HTTP
    inconsistently. The check covers every Markdown file, not
    just an entry's ``## 参考来源`` (references) section: the
    kernel notes cite external sources too, and a plaintext link
    there sends a reader over the same unauthenticated channel.
    All cited sources (vendor, NVD, KEV, research write-ups)
    serve HTTPS, so no legitimate reference needs the plaintext
    form.
37. The standard sections of every ``analysis.md`` and
    ``poc/README.md`` appear in their standard order: checks 2
    and 3 only require the sections to exist (and check 9 that
    each carries content), so an entry drafted by shuffling
    blocks from an old one — references before the root cause,
    the risk notice before the build command — would otherwise
    pass while every reader who scans entries side by side has
    to hunt for the section they expect in a fixed place. The
    background section's title varies, so it is matched by its
    ``背景`` prefix and must sit between the affected-versions
    and root-cause sections; entry-specific extra sections
    (e.g. a PoC README's ``已知局限``) may appear anywhere and
    are left alone. A missing section is already reported by
    checks 2 and 3 and is not double-reported here.
38. Every Markdown file carries exactly one top-level (``# ``)
    title, as its first non-empty line: check 10 only catches a
    repeated ``## `` heading, so a file with no title at all, a
    second ``# `` heading midway (which GitHub renders as a
    competing document title and breaks the heading outline
    readers navigate by), or prose before the title would
    otherwise pass. Every file in the repository already opens
    with its title; a ``# `` line inside a fenced code block is
    code (e.g. a shell comment), not a heading, and is ignored.
39. The standard metadata rows of every ``analysis.md`` appear in
    their standard order: check 8 only requires the rows to exist
    (and check 2 that the "漏洞编号" row names the entry's CVE),
    so an entry drafted by shuffling rows from an old one would
    otherwise pass while readers comparing entries side by side
    have to hunt for a field they expect in a fixed place — the
    same rationale as check 37 for sections, applied to the
    metadata table. The entry-specific trailing relation row may
    appear anywhere and is left alone; a missing row is already
    reported by checks 2 and 8 and is not double-reported here.

Usage:  python3 scripts/check_consistency.py
Exit code 0 = all checks passed, 1 = at least one inconsistency.
"""

import re
import shlex
import shutil
import subprocess
import sys
import tempfile
from datetime import date
from pathlib import Path
from urllib.parse import unquote

ROOT = Path(__file__).resolve().parent.parent

REQUIRED_SECTIONS = [
    "受影响版本",
    "根因分析",
    "补丁对比思路",
    "触发条件",
    "检测与缓解",
    "参考来源",
]

# Standard metadata rows, in addition to the "漏洞编号" row checked
# separately against the directory name below. Every published entry
# carries all of these; only the trailing relation row varies.
REQUIRED_METADATA_ROWS = [
    "厂商标题",
    "受影响组件",
    "漏洞类型",
    "严重程度",
    "发现与报告",
    "在野利用",
    "修复时间",
    "利用前提",
]

POC_REQUIRED_SECTIONS = [
    "它做什么、不做什么",
    "预期现象（仅限测试虚拟机）",
    "编译",
    "运行",
    "风险提示",
]

LINK_RE = re.compile(r"\[[^\]]*\]\(([^)]+)\)")
SECTION_RE = re.compile(r"^## (.+)$", re.M)


def section_bodies(text):
    """Map each ``## `` heading to its stripped body text.

    The body runs until the next ``## `` heading (or end of file);
    a heading with nothing but whitespace after it maps to ``""``,
    which is exactly the header-only case check 9 must catch.
    """
    bodies = {}
    for part in re.split(r"^## ", text, flags=re.M)[1:]:
        if "\n" in part:
            title, body = part.split("\n", 1)
        else:
            title, body = part, ""
        bodies[title.strip()] = body.strip()
    return bodies


def check_links(md_files, errors):
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for match in LINK_RE.finditer(text):
            url = match.group(1).split("#")[0].strip()
            if not url or "://" in url or url.startswith("mailto:"):
                continue
            if not (md.parent / url).resolve().exists():
                errors.append(f"{md.relative_to(ROOT)}: broken link -> {url}")


def github_slug(heading):
    """GitHub's anchor slug for a Markdown heading.

    Lowercased, punctuation stripped (backticks included — only the
    code text survives), spaces become hyphens. ``\\w`` is Unicode
    aware, so CJK characters survive, matching GitHub rendering of
    headings such as ``## 检测与缓解`` -> ``检测与缓解``.
    """
    slug = heading.strip().lower()
    slug = re.sub(r"[^\w\s-]", "", slug)
    return re.sub(r"\s+", "-", slug.strip())


def check_link_anchors(md_files, errors):
    # Check 35: an in-page anchor must name a heading that exists in
    # the target file. Check 4 strips the anchor and only verifies
    # the file, so a mistyped section anchor would otherwise pass
    # while GitHub renders a jump to nowhere.
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for match in LINK_RE.finditer(text):
            raw = match.group(1).strip()
            if not raw or "://" in raw or raw.startswith("mailto:"):
                continue
            if "#" not in raw:
                continue
            path_part, anchor = raw.split("#", 1)
            anchor = unquote(anchor)
            if not anchor:
                continue
            target = md if not path_part else (md.parent / path_part).resolve()
            if not target.exists() or target.suffix.lower() != ".md":
                # A missing file is already reported by check 4;
                # a non-Markdown target has no headings to check.
                continue
            headings = re.findall(
                r"^#{1,6} (.+)$",
                target.read_text(encoding="utf-8"),
                flags=re.M,
            )
            if anchor not in {github_slug(h) for h in headings}:
                errors.append(
                    f"{md.relative_to(ROOT)}: link to {raw} names no "
                    f"heading '{anchor}' in {target.relative_to(ROOT)}"
                )


def check_analysis(entry_dir, errors):
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        errors.append(f"{cve}: missing analysis.md")
        return
    text = analysis.read_text(encoding="utf-8")

    sections = SECTION_RE.findall(text)
    bodies = section_bodies(text)
    for required in REQUIRED_SECTIONS:
        if required not in sections:
            errors.append(f"{cve}: analysis.md missing section '## {required}'")
        elif not bodies[required]:
            errors.append(f"{cve}: analysis.md has an empty section '## {required}'")
    background = [s for s in sections if s.startswith("背景")]
    if not background:
        errors.append(f"{cve}: analysis.md missing a '## 背景…' section")
    elif not bodies[background[0]]:
        errors.append(
            f"{cve}: analysis.md has an empty section '## {background[0]}'"
        )

    if cve not in text.split("## ", 1)[0]:
        errors.append(f"{cve}: CVE ID not named before the first section")

    # Check 31: the title line must name its own CVE ID. Check 2 only
    # requires the ID to appear somewhere in the preamble, so a title
    # copied from another entry would otherwise pass while naming the
    # wrong vulnerability in the document's most prominent line.
    title_match = re.search(r"^# (.+)$", text, flags=re.M)
    if title_match is None:
        errors.append(f"{cve}: analysis.md has no '# ' title line")
    elif cve not in title_match.group(1):
        errors.append(
            f"{cve}: analysis.md title does not name {cve} "
            f"(got: {title_match.group(1)[:60]})"
        )

    table_match = re.search(r"\|\s*漏洞编号\s*\|\s*(CVE-\d+-\d+)\s*\|", text)
    if table_match is None:
        errors.append(f"{cve}: metadata table lacks a '漏洞编号' row")
    elif table_match.group(1) != cve:
        errors.append(
            f"{cve}: metadata table names {table_match.group(1)} "
            f"(expected {cve})"
        )

    preamble = text.split("## ", 1)[0]
    for row in REQUIRED_METADATA_ROWS:
        row_match = re.search(
            r"\|\s*" + re.escape(row) + r"\s*\|\s*([^|]+?)\s*\|", preamble
        )
        if row_match is None:
            errors.append(f"{cve}: metadata table lacks a '{row}' row")
        elif not row_match.group(1).strip():
            errors.append(f"{cve}: metadata table has an empty '{row}' row")

    def metadata_value(row):
        match = re.search(
            r"\|\s*" + re.escape(row) + r"\s*\|\s*([^|]+?)\s*\|", preamble
        )
        return match.group(1).strip() if match else None

    severity = metadata_value("严重程度")
    if severity is not None:
        # Check 14: the "CVSS 3.1" version token itself matches
        # ``\d+\.\d+``, so it must not count as the score. Strip
        # every version token first, then require a decimal score
        # in the 0.0-10.0 range.
        without_versions = re.sub(
            r"CVSS:?\s*v?\d+\.\d+", "", severity
        )
        scores = [
            float(s)
            for s in re.findall(r"\d+\.\d+", without_versions)
        ]
        if not any(0.0 <= score <= 10.0 for score in scores):
            errors.append(
                f"{cve}: metadata table '严重程度' row names no CVSS "
                "score in 0.0-10.0 after the CVSS version "
                f"(got: {severity[:60]})"
            )
    fix_date = metadata_value("修复时间")
    if fix_date is not None:
        date_match = re.search(
            r"(\d{4}) 年 (\d{1,2}) 月 (\d{1,2}) 日", fix_date
        )
        if date_match is None:
            errors.append(
                f"{cve}: metadata table '修复时间' row names no concrete "
                f"date (got: {fix_date[:60]})"
            )
        else:
            # Check 14: the pattern above also matches impossible
            # dates such as 2023 年 2 月 30 日; the date must exist.
            year, month, day = (
                int(group) for group in date_match.groups()
            )
            try:
                parsed_date = date(year, month, day)
            except ValueError:
                errors.append(
                    f"{cve}: metadata table '修复时间' row names an "
                    "impossible calendar date "
                    f"(got: {fix_date[:60]})"
                )
            else:
                # Check 27: a fix date in the future claims a fix
                # that has not happened yet, contradicting the
                # "patched CVEs only" scope.
                if parsed_date > date.today():
                    errors.append(
                        f"{cve}: metadata table '修复时间' row names a "
                        "future date "
                        f"(got: {fix_date[:60]}) — a patched CVE's fix "
                        "date cannot be in the future"
                    )

    poc_readme = entry_dir / "poc" / "README.md"
    trigger = entry_dir / "poc" / "trigger.c"
    if not poc_readme.exists():
        errors.append(f"{cve}: missing poc/README.md")
    if not trigger.exists():
        errors.append(f"{cve}: missing poc/trigger.c")
        return
    header = "\n".join(trigger.read_text(encoding="utf-8").splitlines()[:10])
    if cve not in header:
        errors.append(f"{cve}: trigger.c header does not name {cve}")
    if poc_readme.exists():
        readme = poc_readme.read_text(encoding="utf-8")
        # Check 18: the PoC README must name its own CVE ID, so a
        # README copied from another entry cannot pass while
        # describing the wrong vulnerability.
        if cve not in readme:
            errors.append(
                f"{cve}: poc/README.md does not name {cve} "
                "(PoC README must describe its own entry)"
            )
        has_build_command = any(
            "mingw32-gcc" in line and "trigger.c" in line
            for line in readme.splitlines()
        )
        if not has_build_command:
            errors.append(
                f"{cve}: poc/README.md lacks a mingw build command "
                "for trigger.c"
            )
        poc_sections = SECTION_RE.findall(readme)
        poc_bodies = section_bodies(readme)
        for required in POC_REQUIRED_SECTIONS:
            if required not in poc_sections:
                errors.append(
                    f"{cve}: poc/README.md missing section '## {required}'"
                )
            elif not poc_bodies[required]:
                errors.append(
                    f"{cve}: poc/README.md has an empty section "
                    f"'## {required}'"
                )


def check_poc_compiles(entry_dir, errors):
    """Run the PoC README's documented mingw build command, if possible.

    Returns True only when a build was actually run and succeeded.
    Missing PoC files or a missing build command are already reported
    by ``check_analysis``; a missing compiler is a skip, not an error,
    because the Visual Studio build is the documented alternative.
    """
    cve = entry_dir.name
    poc_readme = entry_dir / "poc" / "README.md"
    trigger = entry_dir / "poc" / "trigger.c"
    if not poc_readme.exists() or not trigger.exists():
        return False
    build_lines = [
        line.strip()
        for line in poc_readme.read_text(encoding="utf-8").splitlines()
        if "mingw32-gcc" in line and "trigger.c" in line
    ]
    if not build_lines:
        return False
    try:
        args = shlex.split(build_lines[0])
    except ValueError as exc:
        errors.append(f"{cve}: mingw build command does not parse: {exc}")
        return False
    if not args or shutil.which(args[0]) is None:
        return False
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            shutil.copy(trigger, Path(tmpdir) / "trigger.c")
            result = subprocess.run(
                args,
                cwd=tmpdir,
                capture_output=True,
                text=True,
                timeout=120,
            )
    except (OSError, subprocess.TimeoutExpired) as exc:
        errors.append(f"{cve}: mingw build failed to run: {exc}")
        return False
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        detail = "; ".join(detail.splitlines()[-3:])
        errors.append(
            f"{cve}: documented mingw build command failed "
            f"(exit {result.returncode}): {detail}"
        )
        return False
    return True


# Weaponization primitives a verification-only trigger must never
# use. Token/privilege manipulation, cross-process injection and
# executable shellcode memory are the payload machinery the README's
# hard rules forbid; a trigger only needs to reach the vulnerable
# code path in its own process. Plain local allocation and
# PAGE_READWRITE protection changes (used to hook a callback-table
# slot in the trigger's own process) are deliberately not listed.
BANNED_TRIGGER_PRIMITIVES = [
    # Token / privilege manipulation.
    "OpenProcessToken", "OpenThreadToken", "NtOpenProcessToken",
    "NtOpenThreadToken", "AdjustTokenPrivileges",
    "NtAdjustPrivilegesToken", "DuplicateToken", "DuplicateTokenEx",
    "NtDuplicateToken", "SetThreadToken", "ImpersonateLoggedOnUser",
    "ImpersonateSelf", "LookupPrivilegeValue", "LookupPrivilegeName",
    "SeDebugPrivilege", "SeImpersonatePrivilege",
    "SeAssignPrimaryTokenPrivilege", "SeTcbPrivilege",
    "TOKEN_ADJUST_PRIVILEGES", "TOKEN_DUPLICATE", "TOKEN_IMPERSONATE",
    "TOKEN_ALL_ACCESS",
    # Cross-process injection.
    "WriteProcessMemory", "ReadProcessMemory", "CreateRemoteThread",
    "CreateRemoteThreadEx", "NtCreateThreadEx", "QueueUserAPC",
    "VirtualAllocEx", "VirtualAllocExNuma", "NtAllocateVirtualMemory",
    "NtWriteVirtualMemory", "NtReadVirtualMemory",
    # Executable shellcode memory.
    "shellcode", "PAGE_EXECUTE_READWRITE", "PAGE_EXECUTE_READ",
    "PAGE_EXECUTE_WRITECOPY",
]

BANNED_TRIGGER_PRIMITIVE_RE = re.compile(
    r"\b(" + "|".join(re.escape(p) for p in BANNED_TRIGGER_PRIMITIVES) + r")\b",
    re.IGNORECASE,
)


def strip_c_comments_and_strings(source):
    """Return C source with comments and string/char literals removed.

    Block comments, line comments and both kinds of literals are
    blanked (not just deleted) so line numbers in the result still
    match the original file. Only code may use a banned primitive,
    so only code is scanned: the trigger headers disclaim these
    very primitives in prose and printf strings may name them too.
    """
    out = []
    i = 0
    n = len(source)
    while i < n:
        two = source[i:i + 2]
        if two == "/*":
            end = source.find("*/", i + 2)
            skipped = source[i:] if end == -1 else source[i:end + 2]
            out.append("\n" * skipped.count("\n"))
            i = n if end == -1 else end + 2
        elif two == "//":
            end = source.find("\n", i + 2)
            i = n if end == -1 else end
        elif source[i] in "\"'":
            quote = source[i]
            start = i
            i += 1
            while i < n:
                if source[i] == "\\":
                    i += 2
                    continue
                if source[i] == quote:
                    i += 1
                    break
                if source[i] == "\n":
                    break
                i += 1
            out.append("\n" * source[start:i].count("\n"))
        else:
            out.append(source[i])
            i += 1
    return "".join(out)


def check_trigger_no_weaponization(entry_dir, errors):
    """Check 26: the trigger source uses no weaponization primitive."""
    cve = entry_dir.name
    trigger = entry_dir / "poc" / "trigger.c"
    if not trigger.exists():
        return  # missing file is already reported by check_analysis
    code = strip_c_comments_and_strings(
        trigger.read_text(encoding="utf-8")
    )
    # One report per primitive (first use): a trigger calling the
    # same banned API ten times is one mistake, not ten.
    first_use = {}
    for match in BANNED_TRIGGER_PRIMITIVE_RE.finditer(code):
        key = match.group(0).lower()
        if key not in first_use:
            first_use[key] = code.count("\n", 0, match.start()) + 1
    for primitive, line_no in sorted(first_use.items()):
        errors.append(
            f"{cve}: trigger.c uses banned weaponization primitive "
            f"'{primitive}' (line {line_no}): verification-only "
            "triggers must not build a payload"
        )


EXTERNAL_LINK_RE = re.compile(r"https?://", re.I)


def check_reference_links(entry_dir, errors):
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    sections = re.split(
        r"^## ", analysis.read_text(encoding="utf-8"), flags=re.M
    )
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None or not EXTERNAL_LINK_RE.search(ref_section):
        errors.append(
            f"{entry_dir.name}: analysis.md cites no external link in "
            "'## 参考来源' (all material must be based on public information)"
        )


def check_external_links_use_https(md_files, errors):
    """Every external link in any Markdown file must use https://.

    Checks 7 and 16-17 accept either scheme, so a plaintext
    reference would pass while sending a reader over an
    unauthenticated channel. The scan covers every Markdown
    file, not just an entry's ``## 参考来源`` section: the
    kernel notes cite external sources too. All cited sources
    serve HTTPS, so no legitimate reference needs http://.
    """
    for md in md_files:
        text = md.read_text(encoding="utf-8")
        for url in re.findall(r"http://[^\s)]+", text, flags=re.I):
            errors.append(
                f"{md.relative_to(ROOT)}: cites a plaintext "
                f"http:// link ({url[:60]}): "
                "external links must use https://"
            )


def check_reference_anchors(entry_dir, errors):
    """References must anchor to the vendor advisory and the NVD entry.

    Check 7 only requires one external link anywhere in the
    references section, so an entry could pass while citing neither
    the vendor's own advisory nor the NVD record — the two sources
    every patched-CVE write-up in this repo is built on. Both must
    appear in ``## 参考来源``. A missing references section is
    already reported by ``check_reference_links`` and is not
    double-reported here.
    """
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    sections = re.split(
        r"^## ", analysis.read_text(encoding="utf-8"), flags=re.M
    )
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None:
        return
    hosts = {
        host.lower()
        for host in re.findall(r"https?://([^/\s)]+)", ref_section, flags=re.I)
    }

    def has_domain(hosts, domain):
        return any(
            host == domain or host.endswith("." + domain) for host in hosts
        )

    if not has_domain(hosts, "microsoft.com"):
        errors.append(
            f"{entry_dir.name}: analysis.md cites no vendor advisory "
            "(microsoft.com) in '## 参考来源' (every entry must anchor "
            "to the vendor's own advisory)"
        )
    if not has_domain(hosts, "nvd.nist.gov"):
        errors.append(
            f"{entry_dir.name}: analysis.md cites no NVD entry "
            "(nvd.nist.gov) in '## 参考来源' (every entry must anchor "
            "to the NVD record)"
        )


def check_reference_anchors_name_cve(entry_dir, errors):
    """Vendor and NVD anchors must name the entry's own CVE ID.

    Check 16 only verifies the domains, so a link to the vendor
    or NVD homepage — or to another CVE's advisory or record —
    would pass while the entry cites no source for the
    vulnerability it describes. At least one microsoft.com link
    and at least one nvd.nist.gov link in ``## 参考来源`` must
    carry the entry's own CVE ID (case-insensitive: MSRC and NVD
    URLs spell the ID in either case). A domain that is absent
    altogether is already reported by check 16 and is not
    double-reported here.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    sections = re.split(
        r"^## ", analysis.read_text(encoding="utf-8"), flags=re.M
    )
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None:
        return
    urls = re.findall(
        r"https?://([^/\s)]+)([^)\s]*)", ref_section, flags=re.I
    )
    cve_lower = cve.lower()
    for domain, label in (
        ("microsoft.com", "vendor advisory"),
        ("nvd.nist.gov", "NVD entry"),
    ):
        domain_urls = [
            host + path
            for host, path in urls
            if host.lower() == domain
            or host.lower().endswith("." + domain)
        ]
        if not domain_urls:
            continue
        if not any(cve_lower in url.lower() for url in domain_urls):
            errors.append(
                f"{cve}: analysis.md cites no {label} for {cve} in "
                "'## 参考来源' (its "
                f"{domain} link(s) name no CVE ID of this entry: "
                f"{domain_urls[0][:60]})"
            )


def check_reference_nvd_links_name_cve(entry_dir, errors):
    """Every NVD record link must name the entry's own CVE ID.

    Check 17 only requires at least one nvd.nist.gov link to name
    the entry's own CVE, so a second NVD link pasted from another
    entry — the classic copy-paste slip when a new analysis is
    drafted from an old one — would pass while sending a reader to
    the wrong record. NVD vulnerability-detail URLs are per-CVE by
    construction (``/vuln/detail/CVE-YYYY-NNNNN``), so every such
    link in ``## 参考来源`` must carry this entry's own CVE ID
    (case-insensitive). Other NVD URLs (e.g. a search page) are not
    record links and are left alone. A missing references section
    or no NVD link at all is already reported by checks 7 and 16
    and is not double-reported here.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    sections = re.split(
        r"^## ", analysis.read_text(encoding="utf-8"), flags=re.M
    )
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None:
        return
    urls = re.findall(
        r"https?://([^/\s)]+)([^)\s]*)", ref_section, flags=re.I
    )
    cve_lower = cve.lower()
    for host, path in urls:
        if not (host.lower() == "nvd.nist.gov"
                or host.lower().endswith(".nvd.nist.gov")):
            continue
        if not path.lower().startswith("/vuln/detail/"):
            continue
        if cve_lower not in (host + path).lower():
            errors.append(
                f"{cve}: analysis.md cites an NVD record for another "
                f"CVE in '## 参考来源' "
                f"({(host + path)[:60]}) — every NVD record link must "
                f"name {cve}"
            )


MSRC_ADVISORY_RE = re.compile(
    r"/(?:update-guide/vulnerability|security-guidance/advisory)/"
    r"(CVE-\d+-\d+)",
    re.I,
)


def check_reference_msrc_links_name_cve(entry_dir, errors):
    """Every MSRC advisory link must name the entry's own CVE ID.

    Check 17 only requires at least one microsoft.com link to name
    the entry's own CVE, so a second advisory link pasted from
    another entry — the same copy-paste slip check 23 closed for
    NVD record links — would pass while sending a reader to the
    wrong advisory. MSRC advisory URLs are per-CVE by construction
    (``/update-guide/vulnerability/CVE-YYYY-NNNNN`` and
    ``/security-guidance/advisory/CVE-YYYY-NNNNN``), so every such
    link in ``## 参考来源`` must carry this entry's own CVE ID
    (case-insensitive). Other microsoft.com URLs (e.g. a
    learn.microsoft.com driver doc) are not advisory links and are
    left alone. A missing references section or no microsoft.com
    link at all is already reported by checks 7 and 16 and is not
    double-reported here.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    sections = re.split(
        r"^## ", analysis.read_text(encoding="utf-8"), flags=re.M
    )
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None:
        return
    urls = re.findall(
        r"https?://([^/\s)]+)([^)\s]*)", ref_section, flags=re.I
    )
    cve_lower = cve.lower()
    for host, path in urls:
        if not (host.lower() == "microsoft.com"
                or host.lower().endswith(".microsoft.com")):
            continue
        advisory = MSRC_ADVISORY_RE.search(path)
        if advisory is None:
            continue
        if advisory.group(1).lower() != cve_lower:
            errors.append(
                f"{cve}: analysis.md cites an MSRC advisory for "
                f"another CVE in '## 参考来源' "
                f"({(host + path)[:60]}) — every MSRC advisory link "
                f"must name {cve}"
            )


def check_reference_kev_link(entry_dir, errors):
    """KEV-listed entries must link their CISA KEV catalog entry.

    Check 17 only anchors the references to the vendor advisory
    and the NVD record, so an entry whose metadata "在野利用" row
    states it was added to CISA's Known Exploited Vulnerabilities
    catalog could pass while citing no KEV record at all — the
    claim would rest on the NVD bullet's passing mention of "KEV
    收录信息" instead of the catalog entry itself. The KEV
    catalog URL is per-CVE by construction
    (``/known-exploited-vulnerabilities-catalog?field_cve=
    CVE-YYYY-NNNNN``), so the link must name this entry's own CVE
    ID (case-insensitive). Entries whose "在野利用" row does not
    claim a KEV listing are left alone. A missing references
    section is already reported by ``check_reference_links`` and
    is not double-reported here.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    text = analysis.read_text(encoding="utf-8")
    preamble = text.split("## ", 1)[0]
    in_the_wild = re.search(
        r"\|\s*在野利用\s*\|\s*([^|]+?)\s*\|", preamble
    )
    if in_the_wild is None:
        return
    if "KEV" not in in_the_wild.group(1):
        return
    sections = re.split(r"^## ", text, flags=re.M)
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None:
        return
    urls = re.findall(
        r"https?://([^/\s)]+)([^)\s]*)", ref_section, flags=re.I
    )
    cve_lower = cve.lower()
    kev_urls = [
        host + path
        for host, path in urls
        if (host.lower() == "cisa.gov"
            or host.lower().endswith(".cisa.gov"))
        and path.lower().startswith(
            "/known-exploited-vulnerabilities-catalog"
        )
    ]
    if not any(cve_lower in url.lower() for url in kev_urls):
        errors.append(
            f"{cve}: metadata '在野利用' row states a CISA KEV "
            "listing but '## 参考来源' cites no KEV catalog "
            f"entry for {cve} (add the cisa.gov/"
            "known-exploited-vulnerabilities-catalog link with "
            f"field_cve={cve})"
        )


def check_reference_kev_links_name_cve(entry_dir, errors):
    """Every KEV catalog link must name the entry's own CVE ID.

    Check 30 only requires at least one KEV link to name the
    entry's own CVE, so a second KEV link pasted from another
    entry — the same copy-paste slip check 23 closed for NVD
    record links and check 24 for MSRC advisory links — would
    otherwise pass while sending a reader to the wrong catalog
    entry. KEV catalog URLs are per-CVE by construction
    (``/known-exploited-vulnerabilities-catalog?field_cve=
    CVE-YYYY-NNNNN``), so every such link in ``## 参考来源``
    must carry this entry's own CVE ID (case-insensitive). A
    missing references section or no KEV link at all is already
    reported by checks 7 and 30 and is not double-reported here.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    sections = re.split(
        r"^## ", analysis.read_text(encoding="utf-8"), flags=re.M
    )
    ref_section = next(
        (s for s in sections if s.startswith("参考来源")), None
    )
    if ref_section is None:
        return
    urls = re.findall(
        r"https?://([^/\s)]+)([^)\s]*)", ref_section, flags=re.I
    )
    cve_lower = cve.lower()
    for host, path in urls:
        if not (host.lower() == "cisa.gov"
                or host.lower().endswith(".cisa.gov")):
            continue
        if not path.lower().startswith(
            "/known-exploited-vulnerabilities-catalog"
        ):
            continue
        if cve_lower not in (host + path).lower():
            errors.append(
                f"{cve}: analysis.md cites a KEV catalog entry for "
                f"another CVE in '## 参考来源' "
                f"({(host + path)[:60]}) — every KEV catalog link "
                f"must name {cve}"
            )


def check_detection_section_names_telemetry(entry_dir, errors):
    """Detection & mitigation must name a defender telemetry source.

    The README positions every detection section as telling a
    defender what can be observed (behavioral traits, Sysmon/ETW/
    EDR telemetry), so a section naming no telemetry source would
    leave a reader with prose and no place to look. Check 9 only
    requires the section to be non-empty. At least one of Sysmon,
    ETW or EDR (case-insensitive) must appear in ``## 检测与缓解``.
    A missing section is already reported by ``check_analysis``
    and is not double-reported here.
    """
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    bodies = section_bodies(analysis.read_text(encoding="utf-8"))
    detection = bodies.get("检测与缓解")
    if detection is None:
        return
    if not re.search(r"sysmon|\betw\b|\bedr\b", detection, flags=re.I):
        errors.append(
            f"{entry_dir.name}: analysis.md names no defender "
            "telemetry source (Sysmon / ETW / EDR) in "
            "'## 检测与缓解' (the section must tell a defender "
            "where to look)"
        )


def check_affected_versions_name_windows(entry_dir, errors):
    """Affected-versions section must name an affected Windows version.

    The section exists to list the affected versions (per the NVD
    CPE list the entries cite), so a section naming no Windows
    version at all would leave a reader with prose and no way to
    tell whether their build is affected. Check 9 only requires
    the section to be non-empty. At least one "Windows 10",
    "Windows 11" or "Windows Server" mention — or a concrete
    build number such as 10.0.19044 — must appear in
    ``## 受影响版本``. A missing section is already reported by
    ``check_analysis`` and is not double-reported here.
    """
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    bodies = section_bodies(analysis.read_text(encoding="utf-8"))
    affected = bodies.get("受影响版本")
    if affected is None:
        return
    if not re.search(
        r"Windows\s+(10|11|Server)|10\.0\.\d+", affected, flags=re.I
    ):
        errors.append(
            f"{entry_dir.name}: analysis.md names no affected "
            "Windows version in '## 受影响版本' (the section must "
            "list the affected Windows versions / builds)"
        )


def check_affected_versions_name_fixed_build(entry_dir, errors):
    """Affected-versions section must name a fixed build number.

    The section exists to give a reader a patch-compliance baseline
    (per the NVD CPE list the entries cite), so a section naming
    only version names ("Windows 10 1803 / 1809 / ...") would leave
    a reader with no build to compare against. Check 22 only
    requires a Windows version name. At least one concrete fixed
    build such as 10.0.19042.804 or 6.2.9200.24216 must appear in
    ``## 受影响版本``. A missing section is already reported by
    ``check_analysis`` and is not double-reported here.
    """
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    bodies = section_bodies(analysis.read_text(encoding="utf-8"))
    affected = bodies.get("受影响版本")
    if affected is None:
        return
    if not re.search(r"\d+\.\d+\.\d{4,5}", affected):
        errors.append(
            f"{entry_dir.name}: analysis.md names no fixed build "
            "number (e.g. 10.0.19042.804) in '## 受影响版本' (the "
            "section must give the fixed build readers compare "
            "against)"
        )


def check_affected_versions_name_kb(entry_dir, errors):
    """Affected-versions section must name a KB article number.

    A fixed build tells a reader which build is patched, but not
    which update to install: the KB number is the identifier
    Windows Update, WSUS, and the Microsoft Update Catalog all
    key on. Check 28 only requires a fixed build. At least one KB
    number such as KB5009543 must appear in ``## 受影响版本``.
    A missing section is already reported by ``check_analysis``
    and is not double-reported here.
    """
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    bodies = section_bodies(analysis.read_text(encoding="utf-8"))
    affected = bodies.get("受影响版本")
    if affected is None:
        return
    if not re.search(r"\bKB\d{6,7}\b", affected):
        errors.append(
            f"{entry_dir.name}: analysis.md names no KB number "
            "(e.g. KB5009543) in '## 受影响版本' (the section "
            "must name the update readers install to reach the "
            "fixed build)"
        )


def check_affected_versions_builds_paired_with_kb(entry_dir, errors):
    """Every fixed build in affected-versions is paired with a KB.

    A fixed build tells a reader which build is patched, and the KB
    number tells them which update installs it — but only if the two
    stay together. Check 28 only requires at least one fixed build
    in the section and check 29 only requires at least one KB
    anywhere in it, so a list item naming a build and no KB would
    otherwise pass while a reader has a build to compare against
    but no update to install. Each list item (a "- " line plus its
    wrapped continuation lines) must name at least as many KB
    numbers as fixed build numbers such as 10.0.19042.804 or
    6.1.7601.26519. Prose outside the list is left alone, and a
    missing section is already reported by ``check_analysis`` and
    is not double-reported here.
    """
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    bodies = section_bodies(analysis.read_text(encoding="utf-8"))
    affected = bodies.get("受影响版本")
    if affected is None:
        return
    items = []
    for line in affected.splitlines():
        if line.startswith("- "):
            items.append(line[2:])
        elif items and line[:1] in (" ", "\t") and line.strip():
            # Wrapped continuation of the current list item; a
            # flush-left line is the prose after the list, not
            # part of the last item.
            items[-1] += " " + line.strip()
    for item in items:
        builds = re.findall(r"\b\d+\.\d+\.\d+\.\d+\b", item)
        kbs = re.findall(r"\bKB\d{6,7}\b", item)
        if len(builds) > len(kbs):
            errors.append(
                f"{entry_dir.name}: '## 受影响版本' list item "
                f"'{item[:80]}' names {len(builds)} fixed build(s) "
                f"({', '.join(builds)}) but only {len(kbs)} KB "
                "number(s) (every fixed build must be paired with "
                "the KB that delivers it)"
            )


def check_detection_entries_name_telemetry(errors):
    """Detection entries must name a defender telemetry source.

    The detection directory's README describes its entries as
    detection notes with "Sysmon / ETW / EDR 可观测点", so an
    entry naming no telemetry source at all would be generic
    advice with no place for a defender to look. Check 19 only
    requires the entry to link to a published analysis. The
    directory's own README.md is the index, not an entry, and is
    excluded — same as check 19.
    """
    detection_dir = ROOT / "detection"
    if not detection_dir.is_dir():
        return
    for entry_file in sorted(
        p for p in detection_dir.glob("*.md") if p.name != "README.md"
    ):
        text = entry_file.read_text(encoding="utf-8")
        if not re.search(r"sysmon|\betw\b|\bedr\b", text, flags=re.I):
            errors.append(
                f"detection/{entry_file.name}: names no defender "
                "telemetry source (Sysmon / ETW / EDR) "
                "(detection entries must tell a defender where to look)"
            )


def check_detection_entries_state_verification_status(errors):
    """Detection entries must state their verification status.

    The detection directory's README promises that untested
    observations are explicitly labelled ``「推测/待验证」``,
    so an entry whose preamble only says its points were not
    verified in a real EDR / ETW environment — without carrying
    the promised label — would leave a reader unable to tell at
    a glance which observations are speculation and which were
    measured. Either the ``「推测/待验证」`` label (untested) or
    a ``已验证`` statement (tested) counts: a future entry whose
    points were actually measured must not be forced to claim
    otherwise. The directory's own README.md states the promise
    itself and is excluded — same as check 21.
    """
    detection_dir = ROOT / "detection"
    if not detection_dir.is_dir():
        return
    for entry_file in sorted(
        p for p in detection_dir.glob("*.md") if p.name != "README.md"
    ):
        text = entry_file.read_text(encoding="utf-8")
        if "推测/待验证" not in text and "已验证" not in text:
            errors.append(
                f"detection/{entry_file.name}: states no verification "
                "status (detection entries must label untested "
                "observations 「推测/待验证」 or state they were "
                "已验证, per detection/README.md)"
            )


def check_readme_index(entry_dirs, errors):
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    indexed = re.findall(r"\(analyses/(CVE-\d+-\d+)/analysis\.md\)", readme)
    for row_cve, link_cve in re.findall(
        r"^\|\s*(CVE-\d+-\d+)\s*\|.*\(analyses/(CVE-\d+-\d+)/analysis\.md\)",
        readme,
        flags=re.M,
    ):
        if row_cve != link_cve:
            errors.append(
                f"README index: table row names {row_cve} but links to "
                f"{link_cve} analysis (row and link CVE must match)"
            )
    for entry_dir in entry_dirs:
        if indexed.count(entry_dir.name) != 1:
            errors.append(
                f"README index: {entry_dir.name} listed "
                f"{indexed.count(entry_dir.name)} times (expected 1)"
            )
    for cve in indexed:
        if cve not in {d.name for d in entry_dirs}:
            errors.append(f"README index: {cve} has no analyses/ directory")


CWE_RE = re.compile(r"CWE-(\d+)")


def check_readme_cwe_matches_metadata(entry_dirs, errors):
    """README index CWE class(es) must match the metadata 漏洞类型 row.

    The index row is what a reader scans first; the metadata row is
    what the analysis itself asserts. Both must name at least one CWE
    and the two sets must be equal, so a dual-portrait entry
    (e.g. CWE-122 / CWE-787) cannot silently drop one side in
    either place.
    """
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    index_cwes = {}
    for row_cve, row_text in re.findall(
        r"^\|\s*(CVE-\d+-\d+)\s*\|(.*)$", readme, flags=re.M
    ):
        if "analyses/" in row_text:
            index_cwes[row_cve] = set(CWE_RE.findall(row_text))
    for entry_dir in entry_dirs:
        cve = entry_dir.name
        analysis = entry_dir / "analysis.md"
        if not analysis.exists():
            continue
        preamble = analysis.read_text(encoding="utf-8").split("## ", 1)[0]
        row_match = re.search(
            r"\|\s*漏洞类型\s*\|\s*([^|]+?)\s*\|", preamble
        )
        if row_match is None:
            errors.append(f"{cve}: metadata table lacks a '漏洞类型' row")
            continue
        metadata_cwes = set(CWE_RE.findall(row_match.group(1)))
        index_set = index_cwes.get(cve)
        if index_set is None:
            errors.append(f"{cve}: README index has no row naming {cve}")
            continue
        if not index_set:
            errors.append(
                f"{cve}: README index row names no CWE class "
                "(index must carry the entry's CWE class)"
            )
        elif not metadata_cwes:
            errors.append(
                f"{cve}: metadata '漏洞类型' row names no CWE class "
                "(analysis must state its CWE class)"
            )
        elif index_set != metadata_cwes:
            errors.append(
                f"{cve}: README index CWE class(es) "
                f"{sorted(index_set)} do not match metadata "
                f"'漏洞类型' CWE class(es) {sorted(metadata_cwes)}"
            )


SYS_RE = re.compile(r"[A-Za-z0-9_.-]+\.sys", re.I)


def check_readme_component_matches_metadata(entry_dirs, errors):
    """README index Component cell must name the entry's driver.

    The index Component column is what a reader scans first; the
    metadata "受影响组件" row is what the analysis itself asserts.
    Both sides name the driver in free prose, so only the ``.sys``
    filename(s) are compared, case-insensitively: every driver the
    index claims must be asserted by the analysis, so a row
    claiming clfs.sys while the analysis says win32kfull.sys
    cannot slip in.
    """
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    index_drivers = {}
    for row_cve, row_text in re.findall(
        r"^\|\s*(CVE-\d+-\d+)\s*\|(.*)$", readme, flags=re.M
    ):
        if "analyses/" in row_text:
            cells = row_text.split("|")
            if cells:
                index_drivers[row_cve] = set(
                    token.lower() for token in SYS_RE.findall(cells[0])
                )
    for entry_dir in entry_dirs:
        cve = entry_dir.name
        index_set = index_drivers.get(cve)
        if index_set is None:
            # Missing index row is already reported by check 13.
            continue
        analysis = entry_dir / "analysis.md"
        if not analysis.exists():
            continue
        preamble = analysis.read_text(encoding="utf-8").split("## ", 1)[0]
        row_match = re.search(
            r"\|\s*受影响组件\s*\|\s*([^|]+?)\s*\|", preamble
        )
        if row_match is None:
            # Missing metadata row is already reported by check 8.
            continue
        metadata_drivers = set(
            token.lower()
            for token in SYS_RE.findall(row_match.group(1))
        )
        if not index_set:
            errors.append(
                f"{cve}: README index Component cell names no driver "
                "file (.sys) (index must carry the entry's driver)"
            )
        elif not metadata_drivers:
            errors.append(
                f"{cve}: metadata '受影响组件' row names no driver "
                "file (.sys) (analysis must state its driver)"
            )
        elif not index_set <= metadata_drivers:
            errors.append(
                f"{cve}: README index driver file(s) "
                f"{sorted(index_set - metadata_drivers)} do not appear "
                "in metadata '受影响组件' row "
                f"(metadata names {sorted(metadata_drivers)})"
            )


def check_detection_index(errors):
    detection_dir = ROOT / "detection"
    index_file = detection_dir / "README.md"
    if not index_file.exists():
        errors.append("detection index: missing detection/README.md")
        return 0
    entry_files = sorted(
        p for p in detection_dir.glob("*.md") if p.name != "README.md"
    )
    text = index_file.read_text(encoding="utf-8")
    sections = re.split(r"^## ", text, flags=re.M)
    index_section = next(
        (s for s in sections if s.startswith("已有条目")), None
    )
    if index_section is None:
        errors.append("detection index: README.md missing '## 已有条目' section")
        return len(entry_files)
    indexed = re.findall(r"\]\(([A-Za-z0-9._-]+\.md)\)", index_section)
    for entry_file in entry_files:
        if indexed.count(entry_file.name) != 1:
            errors.append(
                f"detection index: {entry_file.name} listed "
                f"{indexed.count(entry_file.name)} times (expected 1)"
            )
    for name in indexed:
        if name not in {p.name for p in entry_files} and name != "README.md":
            errors.append(f"detection index: {name} has no detection/ file")
    return len(entry_files)


def check_detection_entries_anchor_to_analysis(entry_dirs, errors):
    """Detection entries must anchor to at least one published analysis.

    The detection directory's README describes its entries as
    detection notes accompanying this repository's vulnerability
    analyses, so an entry that links to no analysis at all would be
    generic advice disconnected from the repo. Only links to
    existing ``analyses/<CVE-ID>/analysis.md`` entries count; a
    link to a missing analysis is already reported by check 4.
    """
    detection_dir = ROOT / "detection"
    if not detection_dir.is_dir():
        return
    published = {d.name for d in entry_dirs}
    for entry_file in sorted(
        p for p in detection_dir.glob("*.md") if p.name != "README.md"
    ):
        text = entry_file.read_text(encoding="utf-8")
        linked = set(
            re.findall(r"analyses/(CVE-\d+-\d+)/analysis\.md", text)
        )
        if not (linked & published):
            errors.append(
                f"detection/{entry_file.name}: links to no published "
                "analysis (detection entries must anchor to at least "
                "one analyses/<CVE-ID>/analysis.md)"
            )


def check_kernel_notes_anchor_to_analysis(entry_dirs, errors):
    """Kernel notes must anchor to at least one published analysis.

    The note describes itself as background for this repository's
    vulnerability analyses, so a note linking to no analysis at
    all would be background disconnected from the repo. Only links
    to existing ``analyses/<CVE-ID>/analysis.md`` entries count; a
    link to a missing analysis is already reported by check 4.
    """
    notes_dir = ROOT / "kernel-notes"
    if not notes_dir.is_dir():
        return
    published = {d.name for d in entry_dirs}
    for note_file in sorted(notes_dir.glob("*.md")):
        text = note_file.read_text(encoding="utf-8")
        linked = set(
            re.findall(r"analyses/(CVE-\d+-\d+)/analysis\.md", text)
        )
        if not (linked & published):
            errors.append(
                f"kernel-notes/{note_file.name}: links to no published "
                "analysis (kernel notes must anchor to at least "
                "one analyses/<CVE-ID>/analysis.md)"
            )


def check_kernel_notes_index(errors):
    notes_dir = ROOT / "kernel-notes"
    if not notes_dir.is_dir():
        errors.append("kernel-notes index: missing kernel-notes/ directory")
        return 0
    entry_files = sorted(notes_dir.glob("*.md"))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    sections = re.split(r"^## ", readme, flags=re.M)
    index_section = next((s for s in sections if s.startswith("Index")), None)
    if index_section is None:
        errors.append("kernel-notes index: README.md missing '## Index' section")
        return len(entry_files)
    notes_parts = index_section.split("Supporting notes:", 1)
    if len(notes_parts) != 2:
        errors.append(
            "kernel-notes index: README.md '## Index' section has no "
            "'Supporting notes:' list"
        )
        return len(entry_files)
    indexed = re.findall(
        r"\(kernel-notes/([A-Za-z0-9._-]+\.md)\)", notes_parts[1]
    )
    for entry_file in entry_files:
        if indexed.count(entry_file.name) != 1:
            errors.append(
                f"kernel-notes index: {entry_file.name} listed "
                f"{indexed.count(entry_file.name)} times (expected 1)"
            )
    for name in indexed:
        if name not in {p.name for p in entry_files}:
            errors.append(f"kernel-notes index: {name} has no kernel-notes/ file")
    return len(entry_files)


def check_section_order(entry_dir, errors):
    """Check 37: standard sections appear in their standard order.

    Checks 2 and 3 only require the sections to exist, so an entry
    whose blocks were shuffled while drafting from an old one would
    pass while readers scanning entries side by side lose the fixed
    layout. Only the standard sections' relative order is enforced:
    entry-specific extra sections may appear anywhere. A missing
    section is already reported by checks 2 and 3, so only the
    sections actually present are compared.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if analysis.exists():
        sections = SECTION_RE.findall(
            analysis.read_text(encoding="utf-8")
        )
        # The background section's title varies ("背景：…"); match
        # it by prefix so it takes its standard slot between the
        # affected-versions and root-cause sections.
        present = [
            "背景" if title.startswith("背景") else title
            for title in sections
        ]
        expected = [
            "受影响版本", "背景", "根因分析", "补丁对比思路",
            "触发条件", "检测与缓解", "参考来源",
        ]
        ordered = [title for title in present if title in expected]
        if ordered != [title for title in expected if title in present]:
            errors.append(
                f"{cve}: analysis.md standard sections are out of "
                f"order (got: {' -> '.join(ordered)}; expected "
                f"{' -> '.join(expected)})"
            )
    poc_readme = entry_dir / "poc" / "README.md"
    if poc_readme.exists():
        sections = SECTION_RE.findall(
            poc_readme.read_text(encoding="utf-8")
        )
        ordered = [
            title for title in sections if title in POC_REQUIRED_SECTIONS
        ]
        if ordered != [
            title for title in POC_REQUIRED_SECTIONS if title in sections
        ]:
            errors.append(
                f"{cve}: poc/README.md standard sections are out of "
                f"order (got: {' -> '.join(ordered)}; expected "
                f"{' -> '.join(POC_REQUIRED_SECTIONS)})"
            )


def check_metadata_row_order(entry_dir, errors):
    """Check 39: standard metadata rows appear in standard order.

    Check 8 only requires the rows to exist, so an entry whose
    metadata rows were shuffled while drafting from an old one
    would pass while readers comparing entries side by side lose
    the fixed layout — the same rationale as check 37 for
    sections, applied to the metadata table. Only the standard
    rows' relative order is enforced: the entry-specific relation
    row may appear anywhere. A missing row is already reported
    by checks 2 and 8, so only the rows actually present are
    compared; a duplicated standard row also fails the comparison.
    """
    cve = entry_dir.name
    analysis = entry_dir / "analysis.md"
    if not analysis.exists():
        return
    preamble = analysis.read_text(encoding="utf-8").split("## ", 1)[0]
    labels = re.findall(r"^\|\s*([^|]+?)\s*\|", preamble, flags=re.M)
    expected = ["漏洞编号"] + REQUIRED_METADATA_ROWS
    ordered = [label for label in labels if label in expected]
    if ordered != [label for label in expected if label in labels]:
        errors.append(
            f"{cve}: analysis.md standard metadata rows are out of "
            f"order (got: {' -> '.join(ordered)}; expected "
            f"{' -> '.join(expected)})"
        )


def check_duplicate_sections(md_files, errors):
    for md in md_files:
        sections = SECTION_RE.findall(md.read_text(encoding="utf-8"))
        for title in sorted(set(sections)):
            if sections.count(title) > 1:
                errors.append(
                    f"{md.relative_to(ROOT)}: duplicated top-level "
                    f"section '## {title}' ({sections.count(title)} times)"
                )


def check_single_top_heading(md_files, errors):
    """Check 38: exactly one ``# `` title, as the first line.

    Check 10 only catches a repeated ``## `` heading, so a file
    with no title, a second ``# `` heading midway, or prose
    before the title would otherwise pass while GitHub renders a
    missing or competing document title. Fenced code blocks are
    stripped first: a ``# `` line there is code (e.g. a shell
    comment), not a heading.
    """
    for md in md_files:
        text = re.sub(
            r"^```.*?^```", "", md.read_text(encoding="utf-8"),
            flags=re.M | re.S,
        )
        titles = re.findall(r"^# (.+)$", text, flags=re.M)
        if len(titles) != 1:
            errors.append(
                f"{md.relative_to(ROOT)}: {len(titles)} top-level "
                f"'# ' titles (expected exactly 1)"
            )
            continue
        first_line = next(
            (line for line in text.splitlines() if line.strip()), ""
        )
        if not first_line.startswith("# "):
            errors.append(
                f"{md.relative_to(ROOT)}: top-level title is not "
                f"the first line (file opens with: {first_line[:60]!r})"
            )


def main():
    errors = []
    entry_dirs = sorted(p for p in (ROOT / "analyses").iterdir() if p.is_dir())
    if not entry_dirs:
        errors.append("no entries found under analyses/")
    compiled = 0
    for entry_dir in entry_dirs:
        check_analysis(entry_dir, errors)
        check_reference_links(entry_dir, errors)
        check_reference_anchors(entry_dir, errors)
        check_reference_anchors_name_cve(entry_dir, errors)
        check_reference_nvd_links_name_cve(entry_dir, errors)
        check_reference_msrc_links_name_cve(entry_dir, errors)
        check_reference_kev_link(entry_dir, errors)
        check_reference_kev_links_name_cve(entry_dir, errors)
        check_detection_section_names_telemetry(entry_dir, errors)
        check_affected_versions_name_windows(entry_dir, errors)
        check_affected_versions_name_fixed_build(entry_dir, errors)
        check_affected_versions_name_kb(entry_dir, errors)
        check_affected_versions_builds_paired_with_kb(entry_dir, errors)
        check_trigger_no_weaponization(entry_dir, errors)
        check_section_order(entry_dir, errors)
        check_metadata_row_order(entry_dir, errors)
        if check_poc_compiles(entry_dir, errors):
            compiled += 1
    check_readme_index(entry_dirs, errors)
    check_readme_cwe_matches_metadata(entry_dirs, errors)
    check_readme_component_matches_metadata(entry_dirs, errors)
    detection_count = check_detection_index(errors)
    check_detection_entries_anchor_to_analysis(entry_dirs, errors)
    check_detection_entries_name_telemetry(errors)
    check_detection_entries_state_verification_status(errors)
    notes_count = check_kernel_notes_index(errors)
    check_kernel_notes_anchor_to_analysis(entry_dirs, errors)
    md_files = sorted(ROOT.rglob("*.md"))
    check_links(md_files, errors)
    check_link_anchors(md_files, errors)
    check_external_links_use_https(md_files, errors)
    check_duplicate_sections(md_files, errors)
    check_single_top_heading(md_files, errors)

    if errors:
        print(f"FAILED: {len(errors)} inconsistency(ies):")
        for error in errors:
            print(f"  - {error}")
        return 1
    if compiled == len(entry_dirs):
        poc_build_note = f"{compiled} PoC build(s) compiled"
    else:
        poc_build_note = (
            f"{compiled}/{len(entry_dirs)} PoC build(s) compiled "
            "(mingw compiler not found for the rest, skipped)"
        )
    print(
        f"OK: {len(entry_dirs)} analyses, {detection_count} detection entries, "
        f"{notes_count} kernel notes, all standard sections (each with "
        "content, in their standard order), titles naming their own CVE ID, standard metadata rows in their standard order, PoC files and build commands, "
        f"{poc_build_note}, "
        "reference links anchored to the vendor advisory and the NVD "
        "entry for the entry's own CVE, no Markdown file citing a "
        "plaintext http:// link, every NVD record link naming "
        "the entry's own CVE, every MSRC advisory link naming the "
        "entry's own CVE, KEV-listed entries linking their own CISA "
        "KEV catalog entry, every KEV catalog link naming the "
        "entry's own CVE, detection sections naming a "
        "defender telemetry source, affected-versions sections naming "
        "an affected Windows version, a fixed build, and a KB number, "
        "with every fixed build paired with its KB number, detection entries anchored "
        "to a published analysis, naming a defender telemetry "
        "source, and stating their verification status "
        "(untested observations labelled 推测/待验证), "
        "kernel notes anchored to a published analysis, "
        "README indexes (including CWE classes) and "
        "Markdown links consistent, in-page anchors naming a real "
        "heading, "
        "no duplicated top-level headings, every Markdown file "
        "carrying exactly one top-level title as its first line, "
        "trigger sources "
        "carrying no weaponization primitive."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
