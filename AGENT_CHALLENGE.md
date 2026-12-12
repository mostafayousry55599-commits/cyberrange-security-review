# CyberRange — Security Review Agent&nbsp;

## Objective

Build an AI-assisted security review agent that analyzes GitHub Pull Requests (PRs) for the CyberRange Flask application. It should help reviewers identify, validate, and prioritize security issues—not replace human review.

## Requirements

- Review only files and lines changed in the PR.  
- Run at least two security scanners, such as Bandit, Semgrep, and `pip-audit`.  
- Normalize scanner results into a common finding format and correlate duplicate or related findings.  
- Validate findings using code context; distinguish actionable issues from likely false positives.  
- Map validated findings to STRIDE categories and explain the reasoning.  
- Assign severity and confidence, with supporting evidence.  
- Keep a record of reviewed false positives so they can be recognized in future reviews. False-positive decisions must be human-approved and scoped appropriately.  
- Handle scanner errors or unavailable tools gracefully and report what was not scanned.  
- Generate both Markdown and JSON reports.  
- Integrate with GitHub Actions to run on PR events and upload the report as an artifact. A PR comment or summary may also be provided.  
- Require human review and approval. The agent must not automatically modify, commit, or merge source code.

## Report Contents

Each finding should include:

- Finding ID and title  
- File and line number(s)  
- Severity and confidence  
- Security category / STRIDE mapping  
- Evidence and explanation  
- Potential impact  
- Recommended remediation  
- Human-review status

## Deliverables

- Agent implementation under `security_agent/`  
- GitHub Actions workflow under `.github/workflows/security-review.yml`  
- Generated reports under `security_reports/`  
- Completed `AGENT_CHALLENGE.md`  
- README documentation describing setup, execution, limitations, and how reviewers use the results

## Evaluation Focus

The solution should demonstrate meaningful scanner integration, PR-change awareness, finding correlation, contextual validation, explainable STRIDE mapping, false-positive handling, useful reports, graceful failure handling, and a clear human-in-the-loop workflow.
---

## Implementation Status

Implemented in `security_agent/`, workflow in
`.github/workflows/security-review.yml`, sample output in
`security_reports/SAMPLE_*`. See `security_agent/README.md` for the full
pipeline description, setup, and limitations.

| Requirement | Status | Where |
|---|---|---|
| Review only files/lines changed in the PR | Implemented | `diff_utils.py` parses the unified diff; `normalize.filter_to_diff()` drops anything outside it |
| At least two security scanners | Implemented (three) | `scanners/bandit_scanner.py`, `scanners/semgrep_scanner.py` (custom rules in `rules/custom_security_rules.yml`), `scanners/pip_audit_scanner.py` |
| Normalize + correlate duplicate findings | Implemented | `schema.Finding` is the common shape; `normalize.correlate()` merges same-issue findings across scanners (CWE match, or keyword match on overlapping lines) |
| Validate with code context; true vs. false positive | Implemented | `ai_validate.py` — Claude API reads the surrounding code and gives a verdict; falls back to a conservative rule-based verdict with no API key |
| Map to STRIDE with reasoning | Implemented | `stride.py`, rule-based (CWE/keyword → STRIDE + explanation), always available even without AI |
| Severity and confidence with evidence | Implemented | `severity.py` combines scanner severity, cross-scanner agreement, and false-positive history; evidence is the actual code snippet read from the file |
| Record of reviewed false positives, human-approved | Implemented | `fp_store.py` + `mark_fp.py` — only a human-run CLI can write an entry; the scan pipeline only reads it |
| Handle scanner errors/unavailable tools gracefully | Implemented | Every `scanners/*.py` wrapper catches missing binaries, non-JSON output, and timeouts, and reports them in the "Scanner status" table instead of crashing |
| Markdown and JSON reports | Implemented | `report.py` — `report.md`, `report.json` |
| GitHub Actions on PR events + artifact + PR comment | Implemented | `.github/workflows/security-review.yml` — uploads `security_reports/` as an artifact, posts/updates one PR comment |
| No automatic modification, commit, or merge | Implemented | The agent only ever writes files under `security_reports/`; nothing in `security_agent/` touches `app.py` or git state |

### Tested against this repository

The scanners and the full pipeline were run against this repo's own
`app.py` (as a simulated PR) during development. Bandit and the custom
Semgrep rules together found 11 correlated findings covering the SQL
injection, SSTI, stored XSS, hardcoded secret key, privilege escalation,
and path traversal issues already documented in `docs/findings/`, plus
`debug=True`. See `security_reports/SAMPLE_report.md` for that actual
output.

### Known gaps / where a human is still needed

- The AI validation step needs `ANTHROPIC_API_KEY` set as a repo secret to
  run; without it every finding is conservatively marked `needs_review`
  rather than auto-triaged.
- Cross-scanner correlation is a heuristic (CWE or keyword match on
  overlapping lines), not a proof of identity — check `merged_from` in the
  JSON report when in doubt.
- pip-audit only runs when a dependency manifest changed in the PR, to
  respect "review only what the PR touched"; it does not catch newly
  disclosed CVEs in untouched dependencies.
