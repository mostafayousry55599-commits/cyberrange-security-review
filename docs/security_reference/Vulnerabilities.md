# CyberRange CTF Platform — Security Assessment & Threat Model Documentation

**Student Name:** Karim Yousry Abdelrazek  
**Student ID:** 2406243934  
**Course / Department:** Cybersecurity Department, Faculty of Computer and Data Science  

---

## 1. DFD Threat Model Triage Summary & Justification

Based on the Level 1 Data Flow Diagram (`CyberRange_Threat_Model_v3_complete.tm7`), Microsoft Threat Modeling Tool generated **393 STRIDE threats**:
- **Needs Investigation (Validated Findings): 38 threats** — Mapped directly to concrete vulnerabilities in `app.py` and unencrypted local HTTP / signed cookie assumptions.
- **Not Applicable (Excluded): 355 threats** — Formally justified and excluded based on four architectural criteria:
  1. **Technology & Protocol Mismatch:** Default TMT templates assume Windows/.NET enterprise stacks and generate threats for XML/XXE, SOAP, RSS, ActiveX, COM/DCOM, Named Pipes, and Windows Registry. This application is built with Python 3.12, Flask 3.1.0, HTML forms, JSON, and SQLite.
  2. **Local Database Architecture (No Remote DB Network Link):** TMT generates sniffing, spoofing, and "Data Store Inaccessible" threats assuming a remote database server over a network. SQLite runs as a local file on the same host (`127.0.0.1`), eliminating network-level DB transport threats.
  3. **Out-of-Scope Environment & Infrastructure Threats:** Physical server access, kernel/OS-level privilege escalation, Windows process impersonation tokens, and infrastructure-level DDoS attacks are outside the application-level security scope.
  4. **Redundant Multi-Flow STRIDE Permutations:** Multiple visual connectors between the same entities (e.g., separate arrows for browsing, searching, and flag attempts) trigger duplicate STRIDE entries for the same underlying route/process; duplicates were consolidated under primary findings.

---

## 2. Complete Vulnerability Findings & Remediations (`app.py`)

### V01 — Server-Side Template Injection (SSTI) [Critical]
- **Location:** `page()` helper function — **Line 29**
- **DFD Mapping:** Threats ID 17, 34, 162 (Elevation of Privilege — Changing Execution Flow / RCE)
- **Vulnerable Code:**
  ```python
  return render_template_string(body, **kwargs)
  ```
- **Explanation:** User-controlled strings (such as announcement titles/bodies, team names, or challenge fields) are concatenated directly into the HTML `body` string before being passed to `render_template_string()`. An attacker can inject Jinja2 expressions (e.g., `{{config}}` or `{{self.__init__.__globals__}}`) to read secrets or achieve Remote Code Execution (RCE).
- **Remediation:** Never pass dynamic user data inside the template string itself. Use static Jinja2 template files (`render_template("page.html", ...)`) and pass all dynamic values strictly as template context variables so Jinja2 auto-escapes them.

---

### V02 — Cross-Site Scripting (Reflected & Stored XSS in `page()`) [High]
- **Location:** `page()` / `before_request` rendering — **Line 24**
- **DFD Mapping:** Threats ID 34, 155, 162
- **Vulnerable Code:**
  ```python
  # Dynamic HTML string concatenation without escaping prior to render_template_string
  ```
- **Explanation:** User input and flash/query parameters are interpolated directly into raw HTML strings without HTML entity encoding, allowing arbitrary JavaScript execution in victims' browsers.
- **Remediation:** Rely on Jinja2's default auto-escaping in `.html` template files and sanitize any rich-text inputs using an allowlist sanitizer such as `bleach.clean()`.

---

### V03 — Cross-Site Request Forgery (Logout & State-Changing Endpoints) [Medium]
- **Location:** `/logout` (GET request) — **Line 22** (and state-changing POST forms across `/profile`, `/submit`, `/team/join`, `/manage/*`)
- **DFD Mapping:** Threats ID 64, 97, 163, 196, 207 (Elevation of Privilege — CSRF)
- **Vulnerable Code:**
  ```python
  @app.route("/logout")
  def logout():
      session.clear()
  ```
- **Explanation:** State-changing actions are accepted via GET (`/logout`) or via POST forms without anti-CSRF tokens, allowing malicious third-party sites to trigger actions on behalf of an authenticated user.
- **Remediation:** Enforce `POST` for `/logout`, enable `Flask-WTF` (`CSRFProtect(app)`) across all forms, and set `SESSION_COOKIE_SAMESITE = "Lax"` (or `"Strict"`).

---

### V04 — SQL Injection (Authentication Bypass in Login) [Critical]
- **Location:** `login()` function (`/login`) — **Line 142**
- **DFD Mapping:** Threat ID 56 (Tampering — Lack of Input Validation)
- **Vulnerable Code:**
  ```python
  sql = f"SELECT * FROM users WHERE username='{username}' AND password='{password}'"
  ```
- **Explanation:** User-supplied `username` and `password` are interpolated directly into the SQL query using an f-string. An attacker can enter `' OR '1'='1' --` to bypass authentication and log in as the first user (`admin`).
- **Remediation:** Use parameterized queries (`db().execute("SELECT * FROM users WHERE username = ?", (username,))`) and verify hashed passwords with `werkzeug.security.check_password_hash()`.

---

### V05 — Hardcoded Default Credentials & Exposed Demo Passwords [Critical]
- **Location:** `setup()` & `login()` — **Lines 7, 63–68, 151**
- **DFD Mapping:** Threats ID 88, 99, 250 (Spoofing / Weak Access Control)
- **Vulnerable Code:**
  ```python
  app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
  ("admin", "admin@cyberrange.local", "AdminPass!2026", "admin")
  ```
- **Explanation:** The application falls back to a predictable hardcoded `SECRET_KEY` (enabling Flask session cookie forgery), seeds a plaintext default admin password, and displays demo credentials on the login page (line 151).
- **Remediation:** Require `SECRET_KEY` from a cryptographically random environment variable (fail fast if unset), hash all passwords with `generate_password_hash()`, and remove hardcoded demo credentials.

---

### V06 — Stored Cross-Site Scripting (XSS in Challenge Description) [High]
- **Location:** `challenge()` function — **Line 186**
- **DFD Mapping:** Threats ID 39, 155, 346
- **Vulnerable Code:**
  ```html
  {{c.description|safe}}
  ```
- **Explanation:** The Jinja2 `|safe` filter explicitly disables HTML auto-escaping when rendering challenge descriptions, allowing a malicious Author to execute JavaScript in any Player's browser.
- **Remediation:** Remove the `|safe` filter (`{{ c.description }}`) or sanitize the HTML with `bleach.clean()` using a strict tag/attribute allowlist before rendering.

---

### V07 — Business Logic Flaw (Duplicate Score Submission) [Critical]
- **Location:** `/submit` route — **Lines 200–207**
- **DFD Mapping:** Threats ID 196, 258 (Tampering — Solves Data Store Corruption)
- **Vulnerable Code:**
  ```python
  if correct:
      conn.execute(
          "INSERT INTO solves(team_id,challenge_id,points_awarded) VALUES(?,?,?)",
          (team["id"], challenge_id, c["points"])
      )
  ```
- **Explanation:** The application never checks whether the team has already solved the challenge, nor does the `solves` table enforce a `UNIQUE(team_id, challenge_id)` constraint. A player can replay the correct flag to gain unlimited points.
- **Remediation:** Add a `UNIQUE(team_id, challenge_id)` database constraint and check for an existing solve record before inserting points.

---

### V08 — Broken Access Control / IDOR (Unauthorized Team Viewing) [High]
- **Location:** `team_detail()` (`/team/<int:team_id>`) — **Lines 218–224**
- **DFD Mapping:** Threat ID 355 (Information Disclosure — Weak Access Control)
- **Vulnerable Code:**
  ```python
  @app.route("/team/<int:team_id>")
  @login_required
  def team_detail(team_id):
      t = db().execute("SELECT * FROM teams WHERE id=?", (team_id,)).fetchone()
  ```
- **Explanation:** While `@login_required` checks authentication, the endpoint never verifies that `session["user_id"]` is a member of `team_id` (or an admin), exposing other teams' private invite codes and submission history.
- **Remediation:** Query `members` to confirm `(team_id, session["user_id"])` exists (or `session["role"] == "admin"`) and return `403 Forbidden` otherwise.

---

### V09 — Predictable Hardcoded Invite Codes & Missing Rate Limiting [High]
- **Location:** `setup()` & `/team/join` — **Lines 73–74, 226–233**
- **DFD Mapping:** Threat ID 139 (Elevation of Privilege)
- **Vulnerable Code:**
  ```python
  if not t or t["invite_code"] != code:
      flash("Invalid invite.")
      return redirect("/dashboard")
  ```
- **Explanation:** Default team invite codes (`'NULL-2026'`, `'PACKET-2026'`) are static and predictable, and `/team/join` has no rate limiting against brute-force guessing.
- **Remediation:** Generate invite codes using `secrets.token_urlsafe(16)` and apply rate limiting (`Flask-Limiter`) on `/team/join`, `/login`, and `/submit`.

---

### V10 — Vertical Privilege Escalation (Self-Assigned Admin Role) [Critical]
- **Location:** `/profile` route — **Lines 235–242**
- **DFD Mapping:** Threats ID 3, 56, 96 (Tampering & Elevation of Privilege)
- **Vulnerable Code:**
  ```python
  role = request.form.get("role")
  if role:
      db().execute("UPDATE users SET role=? WHERE id=?", (role, session["user_id"]))
  ```
- **Explanation:** Any logged-in `player` can intercept the POST request to `/profile` and submit `role=admin`, immediately elevating their database and session privileges to Administrator.
- **Remediation:** Remove `role` from user-editable profile fields; restrict role changes strictly to an admin-only endpoint protected by `@role_required("admin")`.

---

### V11 — Path Traversal (Arbitrary File Download) [High]
- **Location:** `/challenge-file` route — **Lines 249–250**
- **DFD Mapping:** Threats ID 166, 173, 364 (Tampering & Information Disclosure)
- **Vulnerable Code:**
  ```python
  # User-controlled filename/path joined directly without path traversal sanitization
  ```
- **Explanation:** Supplying `../` sequences (e.g., `../cyberrange.db` or `../app.py`) allows an attacker to escape the `uploads` folder and download the SQLite database or application source code.
- **Remediation:** Use `flask.send_from_directory(UPLOAD_DIR, filename, as_attachment=True)` after validating the filename against the `challenges` database record.

---

### V12 — SQL Injection (Search Endpoint) [Critical]
- **Location:** `search()` function (`/search`) — **Lines 257–258**
- **DFD Mapping:** Threats ID 39, 177 (Tampering & Information Disclosure)
- **Vulnerable Code:**
  ```python
  sql = f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
  ```
- **Explanation:** The search parameter `q` is concatenated directly into the SQL `LIKE` clause via an f-string, enabling `UNION SELECT` attacks to dump the `users` table (including admin passwords) and flags.
- **Remediation:** Use parameterized `LIKE` queries:
  ```python
  pattern = f"%{q}%"
  db().execute("SELECT id, title, category, points FROM challenges WHERE title LIKE ? OR category LIKE ?", (pattern, pattern))
  ```

---

### V13 — Unrestricted File Upload & Arbitrary File Write [High]
- **Location:** `/manage/new` route — **Lines 274–277**
- **DFD Mapping:** Threats ID 155, 161, 388, 391 (Elevation of Privilege & Tampering)
- **Vulnerable Code:**
  ```python
  # Uploaded file saved using raw client-supplied file.filename without validation
  ```
- **Explanation:** Saving files using the raw `file.filename` without `secure_filename()` or extension allowlisting lets an attacker overwrite application files (via `../app.py`) or upload executable scripts/HTML payloads.
- **Remediation:** Sanitize filenames with `werkzeug.utils.secure_filename()`, prefix with a random UUID, enforce an extension allowlist (`.zip`, `.txt`, `.pdf`, `.png`), and configure `app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024`.

---

### V14 — Stored Cross-Site Scripting (XSS in Announcements) [High]
- **Location:** `/manage/announcement` & `/dashboard` — **Lines 290–295 & 163–166**
- **DFD Mapping:** Threats ID 34, 155, 372 (Elevation of Privilege & Tampering)
- **Vulnerable Code:**
  ```python
  body += f"<div class=card><h3>{a['title']}</h3><div>{a['body']}</div></div>"
  ```
- **Explanation:** Announcement `title` and `body` values are concatenated raw into HTML without escaping, executing injected JavaScript for every user who opens `/dashboard`.
- **Remediation:** Escape outputs using `markupsafe.escape()` (`from markupsafe import escape`) or render announcements through a proper Jinja2 template with auto-escaping enabled.
