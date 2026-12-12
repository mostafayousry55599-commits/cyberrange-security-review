from __future__ import annotations

from security_agent.schema import Finding, SEVERITY_ORDER
from security_agent.fp_store import is_known_false_positive




def finalize(finding: Finding, fp_store: dict) -> None:
    known = is_known_false_positive(finding.id, fp_store)
    if known:
        finding.status = "confirmed_false_positive"
        finding.confidence = "HIGH"
        finding.human_review_status = "approved"
        finding.explanation = (
            f"{finding.explanation} "
            f"[Previously reviewed and confirmed as a false positive by "
            f"{known['approved_by']} on {known['approved_at'][:10]}: {known['reason']}]"
        ).strip()
        finding.severity = "LOW"
        return

    finding.severity = finding.raw_severity
    if finding.status == "likely_false_positive":
        
        
        idx = max(0, SEVERITY_ORDER.index(finding.severity) - 1)
        finding.severity = SEVERITY_ORDER[idx]
