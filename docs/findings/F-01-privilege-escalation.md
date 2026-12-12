# F-10 — Privilege Escalation via Mass Assignment

- ID: F-10
- Issue: #6
- Pull request: #21
- Owner: Salma Hatem
- Affected route / function: /profile (POST) — profile() function
- Linked threat ID(s) from the model: as agreed in threat-review.md
- STRIDE mapping: Elevation of Privilege, Tampering
- Attacker role: player (any logged-in user, including a regular player)
- Preconditions: logged in with a regular account (tested with maya)
- Affected assets: user role field in the database, the admin-only management page (/manage)
- Severity: Critical — any authenticated user can grant themselves admin privileges with a single form submission

## Reproduction steps
1. Log in as maya / MayaPass!2026 at http://127.0.0.1:8000/login
2. Go to http://127.0.0.1:8000/profile
3. In the "Role preference" field, type `admin` instead of the current value, then press Save.
4. Open http://127.0.0.1:8000/manage directly in the browser.

## Expected behavior
The server should ignore any "role" value submitted by the user through the profile form. A regular player should never be able to change their own role, and /manage should stay forbidden (403) for non-admin users.

## Actual behavior
The role field was updated to "admin" in the database as soon as the form was submitted. After that, /manage opened successfully and showed admin-only content, even though the account was originally a regular player.

## Impact
Any logged-in user, regardless of their real role, can escalate their own privileges to admin by submitting a single form on /profile. This gives them full access to admin-only functionality on /manage, bypassing all authorization checks meant to protect that page.

## Remediation (what was changed and why)
In app.py, the profile() route previously read a "role" field directly from the submitted form (request.form.get("role")) and used it to update the user's role in the database, with no check on who was allowed to change it. This is a classic mass-assignment vulnerability: the server trusted a field the client should never have been allowed to set.
The route no longer reads or processes the "role" field at all — only the "email" field is accepted and updated from the profile form. A user's role can no longer be changed through this endpoint under any circumstance. The @login_required protection remains in place.

## Evidence
- Before the fix: docs/evidence/F-01/before-profile.png, docs/evidence/F-01/before-manage.png, docs/evidence/F-01/before-app.txt
- After the fix: docs/evidence/F-01/after-profile.png, docs/evidence/F-01/after-manage.png

## Regression test
tests/test_F01_privilege_escalation.py logs in as a regular, non-admin user (maya) and:
1. Submits a POST to /profile with role=admin injected alongside the email field.
2. Confirms the request still succeeds (200) without errors.
3. Verifies the admin-only /manage page still returns 403 Forbidden for this user afterward.

Run the suite from the project root:
python -m pip install -r requirements.txt
python -m pytest -q

The test uses a regular-player session and does not store a real account password or reuse the local database.
