#!/usr/bin/env python3
"""Verify GitHub Actions workflow invariants for SINGULARITY Slice 1.

Checks:
1. Both workflows use workflow_dispatch + minimal contents: read permissions.
2. All external GitHub Actions use 40-char immutable commit SHAs.
3. rust-toolchain.toml pins an explicit version (not stable/beta/nightly).
4. windows-build.yml refuses missing Cargo.lock and uses --locked on clippy/test/build.
5. FIX-01: Strictly ordered Finalize -> Status -> Zip -> Compare -> SHA256SUMS -> Upload;
   zero writes to reports after SHA256SUMS.txt; zero circular ZIP self-reference.
6. FIX-02: Expand-Archive verifies internal vs external SHA-256 of BUILD-REPORT.txt & TEST-REPORT.txt.
7. AUD-07: Mandatory discovery & explicit execution of both `slice1_acceptance` and `windows_native`,
   failing on zero discovered/executed/passed tests, with no unused $hasAcceptance/$hasWindows variables.
8. AUD-08: TEST-REPORT.txt is generated from actual CI outputs (never copied from TEST-REPORT.md),
   records SHA/toolchain/targets/counts/gates/external pending status, and finalizes before ZIP/checksums.
"""
from __future__ import annotations

import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
BOOTSTRAP = ROOT / ".github" / "workflows" / "bootstrap-lockfile.yml"
WINBUILD = ROOT / ".github" / "workflows" / "windows-build.yml"
TOOLCHAIN = ROOT / "rust-toolchain.toml"


def check(cond: bool, cid: str, desc: str, detail: str = "") -> bool:
    status = "PASS" if cond else "FAIL"
    suffix = f" ({detail})" if detail else ""
    print(f"[{status}] {cid}: {desc}{suffix}")
    return cond


def main() -> int:
    ok = True
    bs = BOOTSTRAP.read_text(encoding="utf-8")
    wb = WINBUILD.read_text(encoding="utf-8")
    tc = TOOLCHAIN.read_text(encoding="utf-8")

    # 1. Trigger & permissions
    for label, text in [("bootstrap-lockfile.yml", bs), ("windows-build.yml", wb)]:
        ok &= check("workflow_dispatch:" in text, f"WF-{label}-TRIGGER", f"{label} uses workflow_dispatch")
        ok &= check("contents: read" in text, f"WF-{label}-PERM", f"{label} uses contents: read")

    # 2. Immutable 40-hex commit SHAs for all `uses:`
    uses_lines = re.findall(r"uses:\s*(\S+)", bs + "\n" + wb)
    bad_uses = [u for u in uses_lines if not re.match(r"^[^@]+@[0-9a-f]{40}$", u)]
    ok &= check(len(uses_lines) > 0 and not bad_uses, "WF-SHAS", "All external actions pinned to 40-hex commit SHAs", f"count={len(uses_lines)}, bad={bad_uses}")

    # 3. Explicit rust-toolchain.toml channel
    m = re.search(r'^\s*channel\s*=\s*"([^"]+)"', tc, re.MULTILINE)
    channel = m.group(1) if m else ""
    ok &= check(bool(re.match(r"^\d+\.\d+\.\d+$", channel)), "WF-TOOLCHAIN", "rust-toolchain.toml pins explicit semver version", f"channel={channel}")

    # 4. Strict Cargo.lock gates
    ok &= check('Test-Path "Cargo.lock"' in wb and "--locked" in wb, "WF-LOCKFILE", "windows-build.yml requires Cargo.lock and uses --locked")
    for gate in [
        "cargo fmt --all -- --check",
        "cargo clippy --locked --all-targets --all-features -- -D warnings",
        "cargo test --locked --test slice1_acceptance",
        "cargo test --locked --test windows_native",
        "cargo build --release --locked",
    ]:
        ok &= check(gate in wb, "WF-GATE", f"Gate present: {gate}")

    # 5. FIX-01 ordering: Finalize -> Status -> TEST-REPORT write -> Zip -> Compare -> SHA256SUMS -> Upload
    pos_finalize = wb.find("AUD-08 — Finalize BUILD-REPORT.txt")
    pos_status = wb.find("Status: ALL QUALITY GATES PASSED")
    pos_test_report = wb.find('Out-File -FilePath "dist\\TEST-REPORT.txt"')
    pos_zip = wb.find("Compress-Archive -Path")
    pos_fix02 = wb.find("Expand-Archive -Path")
    pos_sums = wb.find('Out-File -FilePath "dist\\SHA256SUMS.txt"')
    pos_upload = wb.find("Upload verified Windows artifacts")
    ordered = (
        0 < pos_finalize < pos_status < pos_test_report < pos_zip < pos_fix02 < pos_sums < pos_upload
    )
    ok &= check(
        ordered,
        "WF-FIX01-ORDER",
        "Step order strictly: Finalize -> Status -> TEST-REPORT -> Zip -> Compare -> SHA256SUMS -> Upload",
        f"positions=({pos_finalize}, {pos_status}, {pos_test_report}, {pos_zip}, {pos_fix02}, {pos_sums}, {pos_upload})",
    )

    # Confirm no writes to BUILD-REPORT.txt or TEST-REPORT.txt after SHA256SUMS generation
    after_sums = wb[pos_sums:] if pos_sums > 0 else ""
    post_write = bool(re.search(r"Out-File.*(BUILD-REPORT|TEST-REPORT)\.txt", after_sums))
    ok &= check(not post_write, "WF-FIX01-IMMUTABLE", "No writes to BUILD-REPORT.txt or TEST-REPORT.txt after SHA256SUMS.txt generation")

    # Confirm SHA256SUMS.txt excluded from ZIP staging
    staging_section = wb[wb.find("Prepare clean staging directory"):pos_fix02]
    no_circular_zip = (
        "Exclude SHA256SUMS.txt" in staging_section
        and "SHA256SUMS" not in staging_section.split("Exclude SHA256SUMS.txt")[1]
    )
    ok &= check(no_circular_zip, "WF-FIX01-NOCIRC", "SHA256SUMS.txt excluded from ZIP staging (no circular reference)")

    # 6. FIX-02 check compares internal vs external SHA-256 of BUILD-REPORT.txt and TEST-REPORT.txt
    ok &= check(
        '("BUILD-REPORT.txt", "TEST-REPORT.txt"' in wb and "$inHash -ne $exHash" in wb,
        "WF-FIX02-COMPARE",
        "Workflow compares internal and external BUILD-REPORT.txt & TEST-REPORT.txt SHA-256 and fails on mismatch",
    )

    # 7. AUD-07: Mandatory target discovery, explicit execution, zero-test failure, no dead vars
    has_acc_disc = (
        "cargo test --locked --test slice1_acceptance -- --list" in wb
        and "if ($accDiscovered -eq 0)" in wb
    )
    has_win_disc = (
        "cargo test --locked --test windows_native -- --list" in wb
        and "if ($winDiscovered -eq 0)" in wb
    )
    ok &= check(
        has_acc_disc and has_win_disc,
        "WF-AUD07-DISCOVERY",
        "Both slice1_acceptance and windows_native have mandatory non-zero discovery gates",
    )

    has_acc_exec = (
        "logs\\test-slice1_acceptance.txt" in wb
        and "$accStats.Passed -eq 0" in wb
        and "$accStats.Failed -gt 0" in wb
    )
    has_win_exec = (
        "logs\\test-windows_native.txt" in wb
        and "$winStats.Passed -eq 0" in wb
        and "$winStats.Failed -gt 0" in wb
    )
    ok &= check(
        has_acc_exec and has_win_exec,
        "WF-AUD07-EXECUTION",
        "Both mandatory targets are explicitly executed with per-target output and pass/fail enforcement",
    )

    no_dead_vars = "$hasAcceptance" not in wb and "$hasWindows" not in wb
    ok &= check(no_dead_vars, "WF-AUD07-NODEAD", "No unused $hasAcceptance/$hasWindows variables remain")

    # 8. AUD-08: TEST-REPORT.txt generated dynamically (never copied from TEST-REPORT.md) with required fields
    no_static_copy = not bool(re.search(r'Copy-Item\s+["\']?TEST-REPORT\.md["\']?\s+["\']?dist\\TEST-REPORT\.txt', wb))
    ok &= check(no_static_copy, "WF-AUD08-NOCOPY", "TEST-REPORT.txt is NOT copied from repository TEST-REPORT.md")

    required_report_fields = [
        "Git Commit SHA:",
        "Pinned Toolchain:",
        "Test Targets Summary",
        "Discovered Tests:",
        "Executed Tests:",
        "Passed Tests:",
        "Failed Tests:",
        "Ignored Tests:",
        "Actual Quality Gate Results",
        "Native Windows 11 runtime verification: PENDING",
        "Real Kilo Code integration (KILO-001..KILO-010): PENDING",
        "does NOT mark all 101 acceptance criteria as PASS",
    ]
    missing_fields = [f for f in required_report_fields if f not in wb]
    ok &= check(
        not missing_fields,
        "WF-AUD08-FIELDS",
        "Generated TEST-REPORT.txt contains all required CI report fields",
        f"missing={missing_fields}",
    )

    # 3b. Toolchain supports Edition 2024 (>= 1.85.0)
    parts = tuple(int(x) for x in channel.split(".")) if re.match(r"^\d+\.\d+\.\d+$", channel) else (0, 0, 0)
    ok &= check(
        parts >= (1, 85, 0),
        "WF-TOOLCHAIN-EDITION2024",
        "Pinned Rust toolchain supports Edition 2024 (>= 1.85.0)",
        f"channel={channel}",
    )

    # 9. Strict count parity (discovered == executed + ignored) & mandatory zero-ignore rule
    parity_checks = [
        "$libDiscovered -ne ($libStats.Executed + $libStats.Ignored)",
        "$accDiscovered -ne ($accStats.Executed + $accStats.Ignored)",
        "$winDiscovered -ne ($winStats.Executed + $winStats.Ignored)",
        "$totalDiscovered -ne ($totalExecuted + $totalIgnored)",
    ]
    missing_parity = [p for p in parity_checks if p not in wb]
    ok &= check(
        not missing_parity,
        "WF-TEST-PARITY",
        "Strict discovered == executed + ignored enforced for lib, slice1_acceptance, windows_native, and aggregate",
        f"missing={missing_parity}",
    )

    no_ignore_ok = (
        "$accStats.Ignored -gt 0" in wb
        and "$winStats.Ignored -gt 0" in wb
        and "MANDATORY IGNORE GATE FAILED" in wb
        and "Count Parity (discovered == executed + ignored): PASS" in wb
    )
    ok &= check(
        no_ignore_ok,
        "WF-MANDATORY-NOIGNORE",
        "Mandatory targets fail if any test is ignored and TEST-REPORT.txt reports parity & zero-ignore status",
    )

    print(f"\nSummary: {'ALL CHECKS PASSED' if ok else 'FAILED'}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
