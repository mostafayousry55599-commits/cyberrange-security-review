from __future__ import annotations

import json
from datetime import datetime, timezone

from security_agent.schema import Finding, SEVERITY_ORDER
from security_agent.scanners import ScanResult



def _sort_key(f: Finding):
    return (-SEVERITY_ORDER.index(f.severity), f.file, f.start_line)


def build_json_report(findings: list[Finding], scan_results: list[ScanResult],
                       pr_number: str | None, commit_sha: str | None) -> dict:
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "pr_number": pr_number,
        "commit_sha": commit_sha,
        "scanners": [
            {"name": r.scanner, "ran": r.ran, "error": r.error,
             "finding_count": len(r.findings)}
            for r in scan_results
        ],
        "findings": [f.to_dict() for f in sorted(findings, key=_sort_key)],
        "summary": {
            "total": len(findings),
            "by_severity": {
                s: sum(1 for f in findings if f.severity == s) for s in SEVERITY_ORDER
            },
            "by_status": {
                status: sum(1 for f in findings if f.status == status)
                for status in {f.status for f in findings}
            },
        },
    }


def build_markdown_report(json_report: dict) -> str:
    lines = ["# Security Review Report", ""]
    lines.append(f"Generated: {json_report['generated_at']}")
    if json_report.get("pr_number"):
        lines.append(f"PR: #{json_report['pr_number']}")
    if json_report.get("commit_sha"):
        lines.append(f"Commit: `{json_report['commit_sha'][:12]}`")
    lines.append("")

    lines.append("## Scanner status")
    lines.append("")
    lines.append("| Scanner | Ran | Findings | Notes |")
    lines.append("|---|---|---|---|")
    for s in json_report["scanners"]:
        status = "Yes" if s["ran"] else "Not scanned"
        note = s["error"] or ""
        lines.append(f"| {s['name']} | {status} | {s['finding_count']} | {note} |")
    lines.append("")

    summary = json_report["summary"]
    lines.append("## Summary")
    lines.append("")
    lines.append(f"**{summary['total']} finding(s)** in the changed lines of this PR.")
    lines.append("")
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in reversed(SEVERITY_ORDER):
        lines.append(f"| {sev} | {summary['by_severity'].get(sev, 0)} |")
    lines.append("")

    if not json_report["findings"]:
        lines.append("No findings in the lines changed by this PR.")
        return "\n".join(lines)

    lines.append("## Findings")
    lines.append("")
    for f in json_report["findings"]:
        lines.append(f"### [{f['id']}] {f['title']}")
        lines.append("")
        lines.append(f"- **File / lines:** `{f['file']}:{f['start_line']}-{f['end_line']}`")
        lines.append(f"- **Source:** {f['source']} (rule `{f['rule_id']}`"
                      + (f", CWE: {f['cwe']}" if f.get("cwe") else "") + ")")
        lines.append(f"- **Severity / Confidence:** {f['severity']} / {f['confidence']}")
        lines.append(f"- **STRIDE:** {', '.join(f['stride']) or 'n/a'} — {f['stride_reasoning']}")
        lines.append(f"- **Status:** {f['status']}")
        lines.append(f"- **Human review:** {f['human_review_status']}")
        if f.get("merged_from"):
            lines.append(f"- **Correlated with:** {len(f['merged_from'])} other scanner result(s)")
        lines.append("")
        if f.get("code_snippet"):
            lines.append("```python")
            lines.append(f["code_snippet"].rstrip())
            lines.append("```")
        if f.get("explanation"):
            lines.append(f"**Explanation:** {f['explanation']}")
        if f.get("impact"):
            lines.append(f"**Impact:** {f['impact']}")
        if f.get("remediation"):
            lines.append(f"**Remediation:** {f['remediation']}")
        lines.append("")
        lines.append("---")
        lines.append("")

    lines.append("_This report is produced by an automated agent and is not a substitute "
                  "for human review. It does not modify, commit, or merge any code._")
    return "\n".join(lines)
