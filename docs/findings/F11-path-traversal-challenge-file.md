# F11 — Path Traversal in Challenge File Download

- **ID:** F11
- **Issue:** #2
- **Pull request:** #4
- **Owner:** Mostafa Yousry
- **Affected route / function:** `/challenge-file/<path:filename>` — `challenge_file()` function
- **Linked threat ID(s) from the model:** 166, 173, 364 (or as agreed in threat-review.md)
- **STRIDE mapping:** Tampering, Information Disclosure
- **Attacker role:** player (any logged-in user, including a regular player)
- **Preconditions:** logged in with a regular account (tested with maya)
- **Affected assets:** application source code, the full database (including password hashes)
- **Severity:** High — the attacker only needs to be logged in, and the impact of the stolen files (the entire database) is very large

## Reproduction steps
1. Log in as `maya` / `MayaPass!2026` at `http://127.0.0.1:8000/login`
2. Get the session cookie value from browser dev tools (F12 → Application → Cookies)
3. Run:
   ```
   curl -i --path-as-is -b "session=<VALUE>" "http://127.0.0.1:8000/challenge-file/../cyberrange.sqlite"
   curl -i --path-as-is -b "session=<VALUE>" "http://127.0.0.1:8000/challenge-file/../../app.py"
   ```

## Expected behavior
The server should reject the request (404) because the requested file is outside the `instance/uploads` folder.

## Actual behavior
Both requests returned `200 OK` and downloaded the files successfully: `cyberrange.sqlite` (53248 bytes) and `app.py` (17097 bytes).

## Impact
Any logged-in user can download the entire database (including password hashes and flags) and the application's source code.

## Remediation (what was changed and why)
In `app.py`, the `challenge_file()` route previously joined the request-controlled
`filename` to `UPLOAD_FOLDER` and passed the resulting path to `send_file()`.
That allowed `../` path segments to escape the uploads directory.

The route now uses Flask's `send_from_directory(UPLOAD_FOLDER, filename,
as_attachment=True)`. Flask delegates path containment to Werkzeug's `safe_join`;
paths that resolve outside the configured upload directory are rejected with
HTTP 404. The `@login_required` protection remains in place.

## Evidence
- Before the fix: `docs/evidence/F11/before-1.jfif`, `docs/evidence/F11/before-2.jfif`, `docs/evidence/F11/before-3.jfif`, `docs/evidence/F11/before-sqlite.bin`, `docs/evidence/F11/before-app.txt`

- After the fix: `docs/evidence/F11/After-1.png`, `docs/evidence/F11/After-1.png`

## Regression test
`tests/test_F11_path_traversal.py` uses an isolated temporary database and
uploads directory. It verifies:

1. A legitimate file inside the upload directory still downloads successfully.
2. `../cyberrange-test.sqlite` is rejected.
3. `../../app.py` is rejected.

Run the suite from the project root:

```bash
python -m pip install -r requirements.txt
python -m pytest -q
```

The test uses a regular-player session and does not store a real account password
or reuse the local database.
