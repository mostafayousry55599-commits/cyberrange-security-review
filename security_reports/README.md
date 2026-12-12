This folder is where the agent writes its real output on every PR run:
`report.md`, `report.json`, `pr_comment.md`. Those three are generated files
and are gitignored-by-convention (regenerated every run) — only the
`SAMPLE_*` files here are committed, to show what real output looks like.

The `SAMPLE_*` files were produced by running the agent against the
project's actual `app.py` (simulated as one large PR, with `--skip-ai`,
since no API key is configured in this sandbox) — every finding in them is
real output from Bandit and the custom Semgrep rules against this
repository's own code, not fabricated example text.
