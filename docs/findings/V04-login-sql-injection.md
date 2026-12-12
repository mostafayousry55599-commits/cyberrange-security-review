# V04 — SQL Injection in Login Identity Lookup

- **Issue:** #1
- **Pull request:** #3
- **Owner:** Karim Yousry Abdelrazek
- **Affected route / function:** `/login` – `login()` function
- **Linked threat ID(s) from the model:** 56 (or as agreed in threat-review.md)
- **STRIDE mapping:** Tampering, Spoofing
- **Attacker role:** unauthenticated remote user / player
- **Preconditions:** access to the `/login` endpoint (`http://127.0.0.1:5000/login`)
- **Affected assets:** `users` table records, authentication flow (`login()`)
- **Severity:** Critical – SQL string interpolation in `/login` allows manipulating the SQL `SELECT` predicate on `identity` (`username` or `email`)

## Reproduction steps
1. Open `http://127.0.0.1:5000/login` in the browser.
2. Submit a SQL injection payload in the `identity` field (e.g., `' OR '1'='1' --`) and observe the vulnerable query behavior and application response.
3. Capture before-fix evidence screenshots (`v04_before_1_payload.png`, `v04_before_2_dashboard.png`) under `docs/evidence/V04/`.

## Expected behavior
The application should treat `identity` strictly as literal data using parameterized SQL placeholders (`?`), reject invalid credentials (`Invalid credentials.`), and allow login only when a matching user record and valid password hash (`check_password_hash`) are verified.

## Actual behavior
Before the fix, `login()` constructed the SQL query via string formatting (`"SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)`), allowing SQL syntax characters in `identity` to alter the query structure. After the fix, parameterized queries block SQL injection bypass attempts while keeping valid login working.

## Impact
Attackers can manipulate SQL query logic in `/login` (`login()`), risking authentication bypass or unauthorized user lookup behavior when combined with weak or misconfigured authentication checks.

## Remediation (what was changed and why)
In `app.py`, the `login()` route previously formatted `identity` directly into the SQL `SELECT` statement.
The route now uses parameterized SQL placeholders (`?`) with `(identity, identity)` passed as query parameters to `db().execute(sql, (identity, identity)).fetchone()`, separating SQL command structure from user input while preserving `check_password_hash()` and session handling.

## Evidence
- Before the fix: `docs/evidence/V04/v04_before_1_payload.png`, `docs/evidence/V04/v04_before_2_dashboard.png`
- After the fix: `docs/evidence/V04/v04_after_pytest.png` (plus `docs/evidence/V04/v04_check.txt`)

## Regression test
`tests/test_smoke.py` verifies login behavior with `pytest`:
1. `test_login_page_loads` confirms `/login` returns HTTP `200`.
2. `test_login_blocks_sql_injection_bypass` confirms `' OR '1'='1' --` with an invalid password returns `Invalid credentials.` and does not access `CyberRange Operations Hub`.
3. `test_login_valid_credentials_succeeds` confirms valid credentials (`admin` / `AdminPass!2026`) redirect to `CyberRange Operations Hub`.

Run the suite from the project root:
```bash
python -m pip install -r requirements.txt
pytest -v