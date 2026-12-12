# F-07 — Duplicate Flag Submission (Business Logic Flaw)

- *ID:* F-07
- *Issue:* #8
- *Pull request:* #9
- *Owner:* Retage Yasser
- *Affected route / function:* /submit/<int:challenge_id> — submit()
- *Preconditions:* logged in as maya (team NullPointers)

## Reproduction steps
1. Log in as maya and open /challenge/1
2. Submit flag{cookie_crumbs} three times
3. Open /leaderboard/1

## Expected behavior
The team gets points once (100).

## Actual behavior
Each submission added points; NullPointers had 300.

## Remediation
Before inserting into solves, the code now checks whether the team already solved the challenge. If yes, no points are added.

## Evidence
- Before: docs/evidence/F-03/before-1.png, before-app.txt
- After: docs/evidence/F-03/after-1.png, after-2.png, after-3.png

## Regression test
tests/test_F03_duplicate_solve.py
