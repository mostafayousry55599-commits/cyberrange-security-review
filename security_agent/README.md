# CyberRange Security Review Agent

An AI-assisted agent that reviews GitHub Pull Requests for security issues.
It runs real scanners, correlates and validates what they find, maps each
finding to STRIDE, and writes a report for a human reviewer. **It never
modifies, commits, or merges code.** Every decision it makes is a
recommendation for a human, except recognizing a false positive a human has
*already* approved before.

## How it works (pipeline)

```
PR opened/updated
   │
   ▼
1. git diff (base...head)            → which files, which exact lines changed
   │
   ▼
2. Scanners, run only on changed .py files / the changed dependency manifest:
     - Bandit            (Python security linter, built-in rule set)
     - Semgrep           (custom rules in security_agent/rules/, tuned to
                           this codebase — no network/registry call needed)
     - pip-audit         (only if requirements.txt itself changed)
   each wrapped so a missing/crashing tool is reported, never crashes the run
   │
   ▼
3. Filter every scanner's raw results down to lines the diff actually touched
   │
   ▼
4. Correlate: two different scanners flagging the same line/CWE become one
   finding, not two
   │
   ▼
5. STRIDE mapping (rule-based; always works even with no AI configured)
   │
   ▼
6. AI context validation (optional, needs ANTHROPIC_API_KEY):
   Claude reads the surrounding code and judges true/false positive,
   confidence, impact, remediation. Falls back to a conservative rule-based
   verdict if no key is set or the call fails for any reason.
   │
   ▼
7. Check security_agent/false_positives.json for anything a human already
   confirmed as a false positive on this exact code before
   │
   ▼
8. Write security_reports/report.md + report.json + pr_comment.md
   │
   ▼
9. GitHub Actions uploads the reports as an artifact and posts/updates one
   PR comment (never a new comment per run)
```

## Running it locally

```bash
pip install bandit semgrep pip-audit
python -m security_agent.run --base origin/main --head HEAD --out security_reports
```

Add `--skip-ai` to skip the Claude API call and always use the rule-based
fallback (useful for quick local runs, or if you don't have an API key).

## Setting up the AI step (optional but recommended)

1. Get an Anthropic API key from console.anthropic.com.
2. In the GitHub repo: **Settings → Secrets and variables → Actions → New
   repository secret**, name it `ANTHROPIC_API_KEY`.
3. That's it — `.github/workflows/security-review.yml` already reads it.

Without this secret, the agent still runs the three scanners, correlates
results, and maps STRIDE; it just can't tell you whether a flagged line is
likely a false positive from reading the surrounding code, so every finding
is conservatively marked `needs_review`.

## Approving a false positive

Only a human runs this, never the agent itself:

```bash
python -m security_agent.mark_fp \
  --id <finding id from report.json> \
  --by "your-github-username" \
  --reason "why this specific code is actually safe"
```

This writes to `security_agent/false_positives.json`. Commit that file like
any other change — the reason and who approved it stay in git history and in
code review, same as any other change to the repo.

**Scope matters.** `--scope exact-match` (the default) means "this exact
code, this exact fingerprint" — if the surrounding code changes even
slightly, the fingerprint changes and the agent will flag it again. Use
`--scope rule-wide` only when a reviewer has decided a whole rule is too
noisy for this codebase, and expect to revisit that decision occasionally.

## How a reviewer should use the results

- Read `security_reports/report.md` (or the PR comment) top to bottom,
  sorted by severity.
- `status: needs_review` or `likely_true_positive` → look at the code
  yourself; the agent's `explanation`, `impact`, and `remediation` fields are
  a starting point, not a verdict.
- `status: likely_false_positive` → still shown, demoted one severity level,
  **not hidden**. If you agree it's a false positive, use `mark_fp` above so
  it's remembered.
- `status: confirmed_false_positive` → a human already reviewed this exact
  code before; the entry names who and when. Worth a second look only if the
  surrounding code changed enough that the old reasoning might not hold.
- The "Scanner status" table at the top of the report tells you if a tool
  failed to run — treat those categories as **unscanned**, not as "clean".

## Known limitations

- Semgrep correlation relies on CWE ids and keyword matching between
  scanners; it is a heuristic, not a proof the two findings are the same
  issue. Check `merged_from` in the JSON report if in doubt.
- pip-audit only runs when a dependency manifest file itself changed in the
  PR, to keep review strictly scoped to the diff. It does not catch newly
  disclosed CVEs in dependencies that were not touched by this PR; run it
  on a schedule separately if you want that.
- The AI step reads only the lines immediately around a finding (plus a
  small padding window), not the whole call graph, so it can still be wrong
  about cross-function logic. Treat its verdict as informed triage, not
  ground truth.
- This agent only scans Python source. It does not scan HTML/JS embedded in
  f-strings as a separate language, though Bandit/Semgrep still catch the
  Python-level patterns that produce that HTML (e.g. the `|safe` filter rule).

## File layout

```
security_agent/
  schema.py            common Finding dataclass
  diff_utils.py         git diff parsing (files + exact changed lines)
  scanners/
    bandit_scanner.py
    semgrep_scanner.py
    pip_audit_scanner.py
  rules/
    custom_security_rules.yml   Semgrep rules tuned to this codebase
  normalize.py          filter-to-diff + cross-scanner correlation
  stride.py             rule-based STRIDE mapping
  ai_validate.py        optional Claude API context validation
  severity.py           combines scanner + AI + false-positive history
  fp_store.py           false_positives.json read/write
  report.py             Markdown + JSON report builders
  pr_comment.py         short PR comment builder
  run.py                CLI entrypoint / orchestrator
  mark_fp.py            human-only CLI to approve a false positive
  false_positives.json  the store itself (starts empty)
```

## Project security reference material

The repository includes project-specific assessment material under
`docs/security_reference/`:

- `Vulnerabilities.md` — the documented V01–V14 vulnerability baseline and
  remediation guidance.
- `DFD-Report-50-Justifications.htm` — the original Microsoft Threat Modeling
  Tool report.
- `THREAT_MODEL_SUMMARY.md` — concise architecture assumptions, triage totals,
  and the 38 `Needs Investigation` threat entries extracted from the DFD report.

The AI validation step includes a small number of potentially related baseline
entries as context. These entries are not proof: the agent must validate the
scanner finding against the actual code around the changed PR lines. STRIDE
mapping remains based on the finding's CWE/rule mapping, with the DFD assumptions
used as supporting architectural context. The 355 `Not Applicable` DFD threats
are not treated as vulnerabilities. If these documents are moved or renamed,
update `security_agent/security_references.py` accordingly.
