<!-- cyberrange-security-agent:report -->
## Automated security review

Found **11** finding(s): 9 HIGH, 2 MEDIUM

| Severity | File:Line | Title | STRIDE |
|---|---|---|---|
| HIGH | `app.py:7` | Hardcoded Secret Key | Spoofing |
| HIGH | `app.py:29` | Render Template String With User Data | Tampering, Elevation of Privilege |
| HIGH | `app.py:29` | Render Template String With User Data | Tampering, Elevation of Privilege |
| HIGH | `app.py:142` | Sql Fstring | Tampering, Information Disclosure |
| HIGH | `app.py:239` | Role Set From Request Without Check | Elevation of Privilege |

...and 6 more in the full report.

Full Markdown/JSON reports are attached to this run as the `security-review-report` artifact.

_This is an automated, AI-assisted check. It does not approve, modify, or merge this PR — a human reviewer must still review it._