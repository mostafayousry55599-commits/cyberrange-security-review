




from security_agent.diff_utils import parse_diff
from security_agent.schema import Finding
from security_agent.normalize import correlate, filter_to_diff


SAMPLE_DIFF = """diff --git a/app.py b/app.py
index 111..222 100644
--- a/app.py
+++ b/app.py
@@ -10,2 +10,3 @@ def f():
     x = 1
+    sql = f"SELECT * FROM t WHERE id={x}"
     return x
"""


def test_parse_diff_finds_added_line():
    diff_map = parse_diff(SAMPLE_DIFF)
    assert "app.py" in diff_map
    assert 11 in diff_map["app.py"].added_lines


def test_filter_to_diff_keeps_only_touched_lines():
    f_in = Finding(id="", source="bandit", rule_id="B608", title="sql fstring",
                    file="app.py", start_line=11, end_line=11,
                    raw_severity="MEDIUM", confidence_scanner="MEDIUM", cwe="CWE-89")
    f_out = Finding(id="", source="bandit", rule_id="B608", title="sql fstring",
                     file="app.py", start_line=500, end_line=500,
                     raw_severity="MEDIUM", confidence_scanner="MEDIUM", cwe="CWE-89")
    diff_map = parse_diff(SAMPLE_DIFF)
    kept = filter_to_diff([f_in, f_out], diff_map)
    assert kept == [f_in]


def test_correlate_merges_same_cwe_overlapping_lines():
    a = Finding(id="a", source="bandit", rule_id="B608", title="hardcoded sql",
                 file="app.py", start_line=11, end_line=11,
                 raw_severity="MEDIUM", confidence_scanner="MEDIUM", cwe="CWE-89")
    b = Finding(id="b", source="semgrep", rule_id="sql-fstring", title="sql fstring",
                 file="app.py", start_line=11, end_line=11,
                 raw_severity="HIGH", confidence_scanner="MEDIUM", cwe="CWE-89")
    merged = correlate([a, b])
    assert len(merged) == 1
    assert "bandit" in merged[0].source and "semgrep" in merged[0].source


def test_correlate_keeps_distinct_issues_separate():
    a = Finding(id="a", source="bandit", rule_id="B608", title="hardcoded sql",
                 file="app.py", start_line=11, end_line=11,
                 raw_severity="MEDIUM", confidence_scanner="MEDIUM", cwe="CWE-89")
    b = Finding(id="b", source="bandit", rule_id="B201", title="debug true",
                 file="app.py", start_line=400, end_line=400,
                 raw_severity="MEDIUM", confidence_scanner="MEDIUM", cwe="CWE-94")
    merged = correlate([a, b])
    assert len(merged) == 2
