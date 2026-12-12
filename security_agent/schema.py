





from __future__ import annotations

import hashlib
from dataclasses import dataclass, field, asdict
from typing import Optional


@dataclass
class Finding:
    
    id: str                      
    source: str                  
    rule_id: str                 
    title: str

    
    file: str
    start_line: int
    end_line: int

    
    raw_severity: str            
                                  
    confidence_scanner: str       

    
    stride: list[str] = field(default_factory=list)
    stride_reasoning: str = ""
    severity: str = "MEDIUM"         
    confidence: str = "MEDIUM"       
    status: str = "needs_review"     
                                      
    evidence: str = ""
    explanation: str = ""
    impact: str = ""
    remediation: str = ""
    human_review_status: str = "pending"  
    cwe: Optional[str] = None
    code_snippet: str = ""
    merged_from: list[str] = field(default_factory=list)  
    not_scanned_reason: Optional[str] = None  

    def fingerprint(self) -> str:




        basis = f"{self.rule_id}|{self.file}|{self.code_snippet.strip()}"
        return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]

    def to_dict(self) -> dict:
        return asdict(self)


SEVERITY_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
CONFIDENCE_ORDER = ["LOW", "MEDIUM", "HIGH"]


def normalize_scale(value: str, order: list[str], default: str) -> str:
    if not value:
        return default
    v = value.strip().upper()
    return v if v in order else default
