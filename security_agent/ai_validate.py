











from __future__ import annotations

import json
import os
import urllib.request
import urllib.error

from security_agent.schema import Finding
from security_agent.security_references import relevant_vulnerability_context

API_URL = "https://api.anthropic.com/v1/messages"
MODEL = "claude-sonnet-4-6"


def _build_prompt(finding: Finding, surrounding_code: str) -> str:
    baseline = relevant_vulnerability_context(finding)
    return f"""You are validating one automated security scanner finding for a Flask
application. Decide if it is a real, exploitable issue given the code shown,
or a likely false positive. Use the project reference material as background only. A
matching baseline entry is not proof that the changed code is vulnerable; verify the
actual changed code shown below. Do not report baseline issues unless supported by
this finding and code context. Respond with ONLY a JSON object, no other text:
{{"verdict": "true_positive" | "false_positive" | "uncertain",
  "confidence": "LOW" | "MEDIUM" | "HIGH",
  "explanation": "one or two sentences",
  "impact": "one sentence on what an attacker could do",
  "remediation": "one or two sentences on the fix"}}

Rule: {finding.rule_id} — {finding.title}
File: {finding.file}, lines {finding.start_line}-{finding.end_line}
Scanner's own explanation: {finding.explanation}

Project vulnerability baseline (context only; not proof):
{baseline}

Code:
```
{surrounding_code}
```
"""


def _call_claude(prompt: str) -> dict | None:
    api_key = os.environ.get("ANTHROPIC_API_KEY")
    if not api_key:
        return None

    payload = json.dumps({
        "model": MODEL,
        "max_tokens": 400,
        "messages": [{"role": "user", "content": prompt}],
    }).encode("utf-8")

    req = urllib.request.Request(
        API_URL, data=payload, method="POST",
        headers={
            "Content-Type": "application/json",
            "x-api-key": api_key,
            "anthropic-version": "2023-06-01",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
    except (urllib.error.URLError, urllib.error.HTTPError, TimeoutError, OSError):
        return None

    text_blocks = [b["text"] for b in body.get("content", []) if b.get("type") == "text"]
    text = "".join(text_blocks).strip()
    
    text = text.strip("`")
    if text.lower().startswith("json"):
        text = text[4:].strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return None


def _rule_based_fallback(finding: Finding) -> dict:




    confidence = "HIGH" if "+" in finding.source else finding.confidence_scanner
    return {
        "verdict": "uncertain",
        "confidence": confidence,
        "explanation": finding.explanation or "No AI validation available; scanner output only.",
        "impact": "Not assessed by AI; see scanner explanation and CWE above.",
        "remediation": "See the scanner's own guidance and the corresponding CWE page.",
    }


def read_surrounding_code(repo_root: str, finding: Finding, pad: int = 5) -> str:
    path = os.path.join(repo_root, finding.file)
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return finding.code_snippet

    start = max(0, finding.start_line - 1 - pad)
    end = min(len(lines), finding.end_line + pad)
    numbered = [f"{i + 1}: {lines[i]}" for i in range(start, end)]
    return "".join(numbered)


def validate(finding: Finding, repo_root: str) -> None:
    code = read_surrounding_code(repo_root, finding)
    prompt = _build_prompt(finding, code)
    verdict = _call_claude(prompt) or _rule_based_fallback(finding)

    finding.status = {
        "true_positive": "likely_true_positive",
        "false_positive": "likely_false_positive",
        "uncertain": "needs_review",
    }.get(verdict.get("verdict", "uncertain"), "needs_review")
    finding.confidence = verdict.get("confidence", finding.confidence_scanner)
    finding.explanation = verdict.get("explanation", finding.explanation)
    finding.impact = verdict.get("impact", "")
    finding.remediation = verdict.get("remediation", "")
