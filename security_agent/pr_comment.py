from __future__ import annotations

from security_agent.schema import SEVERITY_ORDER

MARKER = "<!-- cyberrange-security-agent:report -->"


def build_comment(json_report: dict, report_artifact_name: str = "security-review-report") -> str:
    summary = json_report["summary"]
    lines = [MARKER, "## Automated security review", ""]

    not_scanned = [s for s in json_report["scanners"] if not s["ran"]]
    if not_scanned:
        names = ", ".join(s["name"] for s in not_scanned)
        lines.append(f"Could not run: **{names}** — see the full report for why.")
        lines.append("")

    if summary["total"] == 0:
        lines.append("No findings in the lines this PR changed.")
    else:
        parts = [f"{summary['by_severity'].get(s, 0)} {s}" for s in reversed(SEVERITY_ORDER)
                 if summary["by_severity"].get(s, 0)]
        lines.append(f"Found **{summary['total']}** finding(s): " + ", ".join(parts))
        lines.append("")
        top = sorted(json_report["findings"],
                      key=lambda f: -SEVERITY_ORDER.index(f["severity"]))[:5]
        lines.append("| Severity | File:Line | Title | STRIDE |")
        lines.append("|---|---|---|---|")
        for f in top:
            lines.append(f"| {f['severity']} | `{f['file']}:{f['start_line']}` | {f['title']} "
                          f"| {', '.join(f['stride'])} |")
        if summary["total"] > len(top):
            lines.append("")
            lines.append(f"...and {summary['total'] - len(top)} more in the full report.")

    lines.append("")
    lines.append(f"Full Markdown/JSON reports are attached to this run as the "
                  f"`{report_artifact_name}` artifact.")
    lines.append("")
    lines.append("_This is an automated, AI-assisted check. It does not approve, modify, "
                  "or merge this PR — a human reviewer must still review it._")
    return "\n".join(lines)
