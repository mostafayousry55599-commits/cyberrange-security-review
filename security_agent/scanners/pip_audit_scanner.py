from __future__ import annotations

import json
import os

from security_agent.schema import Finding
from security_agent.scanners import ScanResult, run_tool, tool_available

NAME = "pip-audit"
DEPENDENCY_FILES = ("requirements.txt", "requirements-dev.txt", "Pipfile.lock")


def run(repo_root: str, changed_files: list[str]) -> ScanResult:




    manifest = next((f for f in changed_files if os.path.basename(f) in DEPENDENCY_FILES), None)
    if manifest is None:
        return ScanResult(scanner=NAME, ran=True, findings=[])

    if not tool_available("pip-audit"):
        return ScanResult(scanner=NAME, ran=False,
                           error="pip-audit is not installed or not on PATH")

    cmd = ["pip-audit", "-r", manifest, "-f", "json"]
    code, out, err = run_tool(cmd, cwd=repo_root, timeout=120)

    try:
        data = json.loads(out) if out else {}
    except json.JSONDecodeError:
        return ScanResult(
            scanner=NAME, ran=False,
            error=f"pip-audit produced no valid JSON (exit {code}, likely no network "
                  f"access to the vulnerability database): {err.strip()[:300]}",
        )

    findings = []
    deps = data.get("dependencies", data) if isinstance(data, dict) else data
    if isinstance(deps, dict):
        deps = deps.get("dependencies", [])

    for dep in deps:
        for vuln in dep.get("vulns", []):
            findings.append(Finding(
                id="",
                source=NAME,
                rule_id=vuln.get("id", "UNKNOWN"),
                title=f"{dep['name']}=={dep['version']}: {vuln.get('id')}",
                file=manifest,
                start_line=1,
                end_line=1,
                raw_severity="HIGH",  
                                      
                                      
                confidence_scanner="HIGH",  
                cwe=None,
                code_snippet=f"{dep['name']}=={dep['version']} (fix: {', '.join(vuln.get('fix_versions', []) or ['none available'])})",
                explanation=vuln.get("description", "")[:500],
            ))

    for f in findings:
        f.id = f.fingerprint()

    return ScanResult(scanner=NAME, ran=True, findings=findings)
