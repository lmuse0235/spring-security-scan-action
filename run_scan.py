#!/usr/bin/env python3
"""GitHub Action entrypoint: run the scanner, emit outputs + step summary.

Reads inputs from env (set by action.yml). Exit codes mirror the scanner:
0 = no finding at/above fail-on, 1 = findings at/above fail-on, 2 = bad input.
No network, no dependencies beyond the Python standard library.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from spring_security_scan import SEVERITY_ORDER, render_markdown, scan  # noqa: E402


def main() -> int:
    scan_path = Path(os.environ.get("SCAN_PATH", ".")).expanduser()
    fail_on = os.environ.get("FAIL_ON", "High").strip()
    include_tests = os.environ.get("INCLUDE_TESTS", "false").strip().lower() == "true"
    report_path = Path(os.environ.get("REPORT_PATH", "spring-security-report.md"))

    if fail_on != "never" and fail_on not in SEVERITY_ORDER:
        print(f"::error::fail-on must be High, Medium, Low or never (got {fail_on!r})")
        return 2
    if not scan_path.is_dir():
        print(f"::error::scan path does not exist: {scan_path}")
        return 2

    result = scan(scan_path.resolve(), include_tests=include_tests)
    report = render_markdown(result)
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(report, encoding="utf-8")

    counts = {s: sum(1 for f in result.findings if f.severity == s) for s in SEVERITY_ORDER}
    print(f"Scanned {result.files_scanned} files under {scan_path}: "
          f"{len(result.findings)} findings "
          f"(High {counts['High']} / Medium {counts['Medium']} / Low {counts['Low']}). "
          f"Report: {report_path}")

    # Inline annotations so findings show up on the PR diff.
    for f in result.findings:
        level = "error" if f.severity == "High" else "warning"
        print(f"::{level} file={f.path},line={f.line},title={f.rule} {f.title}::"
              f"[{f.severity}] {f.snippet}")

    github_output = os.environ.get("GITHUB_OUTPUT")
    if github_output:
        with open(github_output, "a", encoding="utf-8") as fh:
            fh.write(f"findings={len(result.findings)}\n")
            fh.write(f"high={counts['High']}\n")
            fh.write(f"report-path={report_path}\n")

    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a", encoding="utf-8") as fh:
            fh.write(report + "\n")

    if fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[fail_on]
    return 1 if any(SEVERITY_ORDER[f.severity] <= threshold for f in result.findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
