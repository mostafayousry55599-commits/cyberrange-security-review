




from __future__ import annotations

from security_agent.diff_utils import ChangedFile
from security_agent.schema import Finding, SEVERITY_ORDER


def filter_to_diff(findings: list[Finding], diff_map: dict[str, ChangedFile]) -> list[Finding]:
    kept = []
    for f in findings:
        changed = diff_map.get(f.file)
        if changed and changed.touches(f.start_line, f.end_line):
            kept.append(f)
    return kept


def _overlaps(a: Finding, b: Finding, slack: int = 2) -> bool:
    return a.file == b.file and not (
        a.end_line + slack < b.start_line or b.end_line + slack < a.start_line
    )


def _same_family(a: Finding, b: Finding) -> bool:






    if a.cwe and b.cwe and a.cwe == b.cwe:
        return True
    
    
    
    
    
    
    keywords = ["sql", "inject", "traversal", "xss", "script", "secret",
                "credential", "privilege", "template", "ssti", "debug"]
    at = a.title.lower()
    bt = b.title.lower()
    return any(k in at and k in bt for k in keywords)


def correlate(findings: list[Finding]) -> list[Finding]:




    merged: list[Finding] = []
    used = [False] * len(findings)

    for i, f in enumerate(findings):
        if used[i]:
            continue
        group = [f]
        used[i] = True
        for j in range(i + 1, len(findings)):
            if used[j]:
                continue
            g = findings[j]
            if g.source == f.source:
                continue
            if _overlaps(f, g) and _same_family(f, g):
                group.append(g)
                used[j] = True

        if len(group) == 1:
            merged.append(f)
            continue

        
        
        group.sort(key=lambda x: SEVERITY_ORDER.index(x.raw_severity))
        primary = group[-1]
        primary.source = "+".join(sorted({g.source for g in group}))
        primary.merged_from = [g.id for g in group if g.id != primary.id]
        primary.confidence_scanner = "HIGH"  
        merged.append(primary)

    return merged
