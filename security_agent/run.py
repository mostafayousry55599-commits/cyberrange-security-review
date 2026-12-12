








from __future__ import annotations

import argparse
import os
import subprocess
import sys

from security_agent import diff_utils, normalize, stride, ai_validate, severity, report, pr_comment, fp_store
from security_agent.scanners import bandit_scanner, semgrep_scanner, pip_audit_scanner, ScanResult


def _current_sha(repo_root: str) -> str | None:
    try:
        out = subprocess.run(["git", "rev-parse", "HEAD"], cwd=repo_root,
                              capture_output=True, text=True, check=False)
        return out.stdout.strip() or None
    except OSError:
        return None


def run_pipeline(repo_root: str, base_ref: str, head_ref: str, out_dir: str,
                  pr_number: str | None, skip_ai: bool = False) -> dict:
    diff_text = diff_utils.get_diff(base_ref, head_ref)
    diff_map = diff_utils.parse_diff(diff_text)
    py_files = diff_utils.changed_files(diff_map)
    all_changed_files = list(diff_map.keys())

    scan_results: list[ScanResult] = [
        bandit_scanner.run(repo_root, py_files),
        semgrep_scanner.run(repo_root, py_files),
        pip_audit_scanner.run(repo_root, all_changed_files),
    ]

    raw_findings = [f for r in scan_results for f in r.findings]
    diff_scoped = normalize.filter_to_diff(raw_findings, diff_map)
    
    
    
    
    correlated = normalize.correlate(diff_scoped)

    store = fp_store.load(os.path.join(repo_root, fp_store.DEFAULT_PATH))

    for finding in correlated:
        stride.apply_stride(finding)
        if not skip_ai:
            ai_validate.validate(finding, repo_root)
        severity.finalize(finding, store)

    commit_sha = _current_sha(repo_root)
    json_report = report.build_json_report(correlated, scan_results, pr_number, commit_sha)
    md_report = report.build_markdown_report(json_report)
    comment = pr_comment.build_comment(json_report)

    os.makedirs(out_dir, exist_ok=True)
    with open(os.path.join(out_dir, "report.json"), "w", encoding="utf-8") as fh:
        import json as _json
        _json.dump(json_report, fh, indent=2)
    with open(os.path.join(out_dir, "report.md"), "w", encoding="utf-8") as fh:
        fh.write(md_report)
    with open(os.path.join(out_dir, "pr_comment.md"), "w", encoding="utf-8") as fh:
        fh.write(comment)

    return json_report


def main() -> int:
    parser = argparse.ArgumentParser(description="CyberRange security review agent")
    parser.add_argument("--base", required=True, help="base git ref (e.g. origin/main)")
    parser.add_argument("--head", default="HEAD", help="head git ref (default: HEAD)")
    parser.add_argument("--repo-root", default=".", help="path to the git repo")
    parser.add_argument("--out", default="security_reports", help="output directory for reports")
    parser.add_argument("--pr-number", default=os.environ.get("PR_NUMBER"))
    parser.add_argument("--skip-ai", action="store_true",
                         help="skip the Claude API validation step (rule-based verdicts only)")
    parser.add_argument("--fail-on", default=None,
                         help="exit non-zero if any finding reaches this severity or above "
                              "(LOW|MEDIUM|HIGH|CRITICAL); default: never fail the build")
    args = parser.parse_args()

    json_report = run_pipeline(args.repo_root, args.base, args.head, args.out,
                                args.pr_number, skip_ai=args.skip_ai)

    print(f"Wrote reports to {args.out}/ "
          f"({json_report['summary']['total']} finding(s)).")

    if args.fail_on:
        from security_agent.schema import SEVERITY_ORDER
        threshold = SEVERITY_ORDER.index(args.fail_on.upper())
        if any(SEVERITY_ORDER.index(f["severity"]) >= threshold
               for f in json_report["findings"]):
            print(f"::warning::Findings at or above {args.fail_on} severity found; "
                  f"human review required before merge.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
