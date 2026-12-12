# Security Review Report

Generated: 2026-12-12T22:18:48.443254+00:00
Commit: `21adb96dd629`

## Scanner status

| Scanner | Ran | Findings | Notes |
|---|---|---|---|
| bandit | Yes | 2 |  |
| semgrep | Yes | 8 |  |
| pip-audit | Yes | 0 |  |

## Summary

**1 finding(s)** in the changed lines of this PR.

| Severity | Count |
|---|---|
| CRITICAL | 0 |
| HIGH | 1 |
| MEDIUM | 0 |
| LOW | 0 |

## Findings

### [1063aa9cc3d78c6d] Sql Fstring

- **File / lines:** `app.py:270-270`
- **Source:** semgrep (rule `cyberrange-sql-fstring`, CWE: CWE-89)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Tampering, Information Disclosure — Unsanitized input reaches a SQL query, so an attacker can alter the query's logic (Tampering) and potentially read data they should not have access to (Information Disclosure). Project DFD context assumes a local Flask/SQLite deployment; remote-database network threats should not be inferred without evidence.
- **Status:** needs_review
- **Human review:** pending

```python
    sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
```
**Explanation:** SQL query built with an f-string or % / .format() using a variable. Use a parameterized query (sqlite3 "?" placeholders) instead.


---

_This report is produced by an automated agent and is not a substitute for human review. It does not modify, commit, or merge any code._