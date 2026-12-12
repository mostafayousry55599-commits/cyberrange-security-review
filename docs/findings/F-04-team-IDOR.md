# F-08 — IDOR in Team Details & Activity API

- **ID:** F-08
- **Issue:** #7
- **Pull request:** #10
- **Owner:** Toqa Mohamed
- **Affected route / function:** `/team/<int:team_id>` — `team_detail()` and `/api/team/<int:tid>/activity` — `api_team_activity()`
- **Preconditions:** logged in as maya (member of team 1 only)

## Reproduction steps
1. Log in as maya.
2. Open /team/2 and /api/team/2/activity (team PacketPirates).

## Expected behavior
The server returns 403 Forbidden because maya is not a member of team 2.

## Actual behavior
The server returned the team members and the full activity JSON (usernames and submitted flags).

## Remediation
Added `is_team_member()` and call it in both routes; non-members get 403.

## Evidence
- Before: docs/evidence/F-04/before-1.png, before-2.png, before-app.txt
- After: docs/evidence/F-04/after-1.png, after-2.png, after-3.png

## Regression test
tests/test_F04_team_idor.py
