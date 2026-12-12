"""Load project security-assessment references without treating them as findings."""
from __future__ import annotations

import os
import re
from pathlib import Path


def _reference_dir() -> Path:
    return Path(__file__).resolve().parent.parent / "docs" / "security_reference"


def _read_vulnerability_sections() -> list[tuple[str, str]]:
    path = _reference_dir() / "Vulnerabilities.md"
    try:
        content = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    sections = re.split(r"(?=^### V\d+\s+—)", content, flags=re.MULTILINE)
    return [(s.splitlines()[0].strip("# "), s.strip()) for s in sections
            if re.match(r"^### V\d+\s+—", s)]


def relevant_vulnerability_context(finding, limit: int = 2) -> str:
    """Return a few likely related baseline entries; never use them as proof."""
    sections = _read_vulnerability_sections()
    if not sections:
        return "Reference vulnerability baseline unavailable."

    haystack = " ".join([
        getattr(finding, "title", ""), getattr(finding, "rule_id", ""),
        getattr(finding, "cwe", "") or "", getattr(finding, "explanation", ""),
    ]).lower()
    tokens = {t for t in re.findall(r"[a-z0-9-]{3,}", haystack)
              if t not in {"the", "and", "for", "with", "from", "this", "that"}}
    ranked = []
    for title, body in sections:
        text = (title + " " + body).lower()
        overlap = sum(1 for token in tokens if token in text)
        if overlap:
            ranked.append((overlap, title, body))
    ranked.sort(key=lambda item: item[0], reverse=True)
    if not ranked:
        return "No directly matching entry was identified in the project vulnerability baseline."
    return "\n\n".join(body[:1800] for _, _, body in ranked[:limit])


def threat_model_context() -> str:
    """Read only the threat-model assumptions and triage counts for STRIDE context."""
    path = _reference_dir() / "THREAT_MODEL_SUMMARY.md"
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:6000]
    except OSError:
        return "Threat-model summary unavailable."
