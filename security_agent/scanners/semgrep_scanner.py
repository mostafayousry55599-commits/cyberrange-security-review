from __future__ import annotations

import json
import os
import re

from security_agent.schema import Finding
from security_agent.scanners import ScanResult, run_tool, tool_available

NAME = "semgrep"
_RULES_PATH = os.path.join(os.path.dirname(__file__), "..", "rules", "custom_security_rules.yml")

_SEVERITY_MAP = {"ERROR": "HIGH", "WARNING": "MEDIUM", "INFO": "LOW"}
_CWE_ID_RE = re.compile(r"CWE-\d+")


def _canonical_cwe(raw: str | None) -> str | None:




    if not raw:
        return None
    m = _CWE_ID_RE.search(raw)
    return m.group(0) if m else None


def _read_snippet(repo_root: str, file_path: str, start: int, end: int) -> str:





    try:
        with open(os.path.join(repo_root, file_path), "r",
                   encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return ""
    s = max(0, start - 1)
    e = min(len(lines), end)
    return "".join(lines[s:e])


def run(repo_root: str, files: list[str]) -> ScanResult:
    if not files:
        return ScanResult(scanner=NAME, ran=True, findings=[])

    if not tool_available("semgrep"):
        return ScanResult(scanner=NAME, ran=False,
                           error="semgrep is not installed or not on PATH")

    rules_path = os.path.abspath(_RULES_PATH)
    if not os.path.exists(rules_path):
        return ScanResult(scanner=NAME, ran=False,
                           error=f"custom rule file missing: {rules_path}")

    cmd = ["semgrep", "--config", rules_path, "--json", "--metrics=off", *files]
    code, out, err = run_tool(cmd, cwd=repo_root)

    try:
        data = json.loads(out) if out else {}
    except json.JSONDecodeError:
        return ScanResult(scanner=NAME, ran=False,
                           error=f"semgrep produced no valid JSON (exit {code}): {err.strip()[:300]}")

    if data.get("errors"):
        
        
        
        partial_error = "; ".join(e.get("message", str(e)) for e in data["errors"])[:300]
    else:
        partial_error = None

    findings = []
    for item in data.get("results", []):
        rule_id = item.get("check_id", "unknown").split(".")[-1]
        meta = item.get("extra", {}).get("metadata", {})
        sev = _SEVERITY_MAP.get(item.get("extra", {}).get("severity", "WARNING"), "MEDIUM")
        findings.append(Finding(
            id="",
            source=NAME,
            rule_id=rule_id,
            title=rule_id.replace("-", " ").replace("cyberrange ", "").title(),
            file=item["path"],
            start_line=item["start"]["line"],
            end_line=item["end"]["line"],
            raw_severity=sev,
            confidence_scanner="MEDIUM",  
                                           
                                           
            cwe=_canonical_cwe(meta.get("cwe")),
            code_snippet=_read_snippet(repo_root, item["path"],
                                        item["start"]["line"], item["end"]["line"]),
            explanation=item.get("extra", {}).get("message", ""),
        ))

    for f in findings:
        f.id = f.fingerprint()

    return ScanResult(scanner=NAME, ran=True, findings=findings, error=partial_error)
