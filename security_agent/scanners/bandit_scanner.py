from __future__ import annotations

import json

from security_agent.schema import Finding, normalize_scale, SEVERITY_ORDER, CONFIDENCE_ORDER
from security_agent.scanners import ScanResult, run_tool, tool_available

NAME = "bandit"


def run(repo_root: str, files: list[str]) -> ScanResult:
    if not files:
        return ScanResult(scanner=NAME, ran=True, findings=[])

    if not tool_available("bandit"):
        return ScanResult(scanner=NAME, ran=False,
                           error="bandit is not installed or not on PATH")

    cmd = ["bandit", "-f", "json", "-q", *files]
    code, out, err = run_tool(cmd, cwd=repo_root)

    
    
    
    try:
        data = json.loads(out) if out else {}
    except json.JSONDecodeError:
        return ScanResult(scanner=NAME, ran=False,
                           error=f"bandit produced no valid JSON (exit {code}): {err.strip()[:300]}")

    findings = []
    for item in data.get("results", []):
        file_path = item["filename"].lstrip("./")
        line = item.get("line_number", 0)
        line_range = item.get("line_range") or [line]
        findings.append(Finding(
            id="",
            source=NAME,
            rule_id=item.get("test_id", "UNKNOWN"),
            title=item.get("test_name", item.get("issue_text", "Bandit finding")),
            file=file_path,
            start_line=min(line_range) if line_range else line,
            end_line=max(line_range) if line_range else line,
            raw_severity=normalize_scale(item.get("issue_severity"), SEVERITY_ORDER, "MEDIUM"),
            confidence_scanner=normalize_scale(item.get("issue_confidence"), CONFIDENCE_ORDER, "MEDIUM"),
            cwe=f"CWE-{item['issue_cwe']['id']}" if item.get("issue_cwe") else None,
            code_snippet=item.get("code", ""),
            explanation=item.get("issue_text", ""),
        ))

    for f in findings:
        f.id = f.fingerprint()

    return ScanResult(scanner=NAME, ran=True, findings=findings, error=data.get("errors") or None)
