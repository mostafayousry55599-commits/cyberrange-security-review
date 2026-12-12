from security_agent.schema import Finding
from security_agent.security_references import relevant_vulnerability_context, threat_model_context
from security_agent.stride import apply_stride


def test_vulnerability_baseline_is_used_as_context():
    finding = Finding(
        id="x", source="bandit", rule_id="B608", title="Possible SQL injection",
        file="app.py", start_line=142, end_line=142,
        raw_severity="HIGH", confidence_scanner="MEDIUM", cwe="CWE-89",
        explanation="User input may reach a SQL query.",
    )
    context = relevant_vulnerability_context(finding)
    assert "SQL Injection" in context
    assert "V04" in context or "V12" in context


def test_threat_model_summary_is_available():
    context = threat_model_context()
    assert "393" in context
    assert "38" in context
    assert "355" in context


def test_stride_mapping_still_uses_finding_cwe():
    finding = Finding(
        id="x", source="bandit", rule_id="B608", title="Possible SQL injection",
        file="app.py", start_line=142, end_line=142,
        raw_severity="HIGH", confidence_scanner="MEDIUM", cwe="CWE-89",
    )
    apply_stride(finding)
    assert "Tampering" in finding.stride
    assert "Information Disclosure" in finding.stride
    assert "local Flask/SQLite" in finding.stride_reasoning
