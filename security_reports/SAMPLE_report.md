# Security Review Report

Generated: 2026-12-12T10:15:58.272749+00:00
PR: #999
Commit: `43f281a70875`

## Scanner status

| Scanner | Ran | Findings | Notes |
|---|---|---|---|
| bandit | Yes | 3 |  |
| semgrep | Yes | 11 |  |
| pip-audit | Yes | 0 |  |

## Summary

**11 finding(s)** in the changed lines of this PR.

| Severity | Count |
|---|---|
|  CRITICAL | 0 |
|  HIGH | 9 |
|  MEDIUM | 2 |
|  LOW | 0 |

## Findings

###  [4c5e7d9403ffb7ad] Hardcoded Secret Key

- **File / lines:** `app.py:7-7`
- **Source:** semgrep (rule `cyberrange-hardcoded-secret-key`, CWE: CWE-798)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Spoofing — A predictable or hardcoded secret lets an attacker forge tokens/sessions and impersonate (spoof) another identity if the real secret is never set.
- **Status:** needs_review
- **Human review:** pending

```python
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")
```
**Explanation:** A literal fallback/default value is used for SECRET_KEY or a credential. If the environment variable is unset, a predictable secret is used in production.


---

###  [de0bee8fdc5900fd] Render Template String With User Data

- **File / lines:** `app.py:29-29`
- **Source:** semgrep (rule `cyberrange-render-template-string-with-user-data`, CWE: CWE-1336)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Tampering, Elevation of Privilege — Rendering attacker-influenced text as a template lets an attacker run template expressions on the server, which can tamper with server state or escalate to code execution.
- **Status:** needs_review
- **Human review:** pending

```python
    return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))
```
**Explanation:** render_template_string() renders its first argument as a Jinja2 template. If that string includes unescaped request/user-controlled data, this is server-side template injection (SSTI).


---

###  [de0bee8fdc5900fd] Render Template String With User Data

- **File / lines:** `app.py:29-29`
- **Source:** semgrep (rule `cyberrange-render-template-string-with-user-data`, CWE: CWE-1336)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Tampering, Elevation of Privilege — Rendering attacker-influenced text as a template lets an attacker run template expressions on the server, which can tamper with server state or escalate to code execution.
- **Status:** needs_review
- **Human review:** pending

```python
    return render_template_string(LAYOUT, body=render_template_string(body, **kwargs))
```
**Explanation:** render_template_string() renders its first argument as a Jinja2 template. If that string includes unescaped request/user-controlled data, this is server-side template injection (SSTI).


---

###  [59895b57d4f531e1] Sql Fstring

- **File / lines:** `app.py:142-142`
- **Source:** bandit+semgrep (rule `cyberrange-sql-fstring`, CWE: CWE-89)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Tampering, Information Disclosure — Unsanitized input reaches a SQL query, so an attacker can alter the query's logic (Tampering) and potentially read data they should not have access to (Information Disclosure).
- **Status:** needs_review
- **Human review:** pending
- **Correlated with:** 1 other scanner result(s)

```python
        sql = "SELECT * FROM users WHERE username = '%s' OR email = '%s'" % (identity, identity)
```
**Explanation:** SQL query built with an f-string or % / .format() using a variable. Use a parameterized query (sqlite3 "?" placeholders) instead.


---

###  [e43639f87a316f99] Role Set From Request Without Check

- **File / lines:** `app.py:239-239`
- **Source:** semgrep (rule `cyberrange-role-set-from-request-without-check`, CWE: CWE-269)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Elevation of Privilege — A privilege field is written from user input without checking the caller's own role, letting any user grant themselves higher privileges.
- **Status:** needs_review
- **Human review:** pending

```python
        role=request.form.get("role"); email=request.form.get("email","")
```
**Explanation:** A value taken directly from request form/args/json is written to a "role" (or similar privilege) column without checking the caller's own privilege first. This allows self-privilege-escalation.


---

###  [78e24039ad7afde1] Path Join User Filename

- **File / lines:** `app.py:250-250`
- **Source:** semgrep (rule `cyberrange-path-join-user-filename`, CWE: CWE-22)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Information Disclosure, Tampering — A path built from user input without containment lets an attacker read (or in some routes, write) files outside the intended directory.
- **Status:** needs_review
- **Human review:** pending

```python
    path=os.path.join(app.config["UPLOAD_FOLDER"],filename)
```
**Explanation:** os.path.join() with a value that looks like a user-supplied filename, with no secure_filename()/path containment check before it is used to read or write a file. This allows path traversal via "../".


---

###  [1063aa9cc3d78c6d] Sql Fstring

- **File / lines:** `app.py:258-258`
- **Source:** bandit+semgrep (rule `cyberrange-sql-fstring`, CWE: CWE-89)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Tampering, Information Disclosure — Unsanitized input reaches a SQL query, so an attacker can alter the query's logic (Tampering) and potentially read data they should not have access to (Information Disclosure).
- **Status:** needs_review
- **Human review:** pending
- **Correlated with:** 1 other scanner result(s)

```python
    sql=f"SELECT id,title,category,points FROM challenges WHERE title LIKE '%{q}%' OR category LIKE '%{q}%'"
```
**Explanation:** SQL query built with an f-string or % / .format() using a variable. Use a parameterized query (sqlite3 "?" placeholders) instead.


---

###  [eb6e30ffd1f15644] Path Join User Filename

- **File / lines:** `app.py:277-277`
- **Source:** semgrep (rule `cyberrange-path-join-user-filename`, CWE: CWE-22)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Information Disclosure, Tampering — A path built from user input without containment lets an attacker read (or in some routes, write) files outside the intended directory.
- **Status:** needs_review
- **Human review:** pending

```python
            f.save(os.path.join(app.config["UPLOAD_FOLDER"],filename))
```
**Explanation:** os.path.join() with a value that looks like a user-supplied filename, with no secure_filename()/path containment check before it is used to read or write a file. This allows path traversal via "../".


---

###  [ecaeac5d495c5d2b] flask_debug_true

- **File / lines:** `app.py:320-320`
- **Source:** bandit+semgrep (rule `B201`, CWE: CWE-94)
- **Severity / Confidence:** HIGH / MEDIUM
- **STRIDE:** Information Disclosure, Elevation of Privilege — An interactive debugger exposed outside local development can both leak internal state and allow arbitrary code execution.
- **Status:** needs_review
- **Human review:** pending
- **Correlated with:** 1 other scanner result(s)

```python
319     with app.app_context(): setup()
320     app.run(host="127.0.0.1",port=5000,debug=True)
```
**Explanation:** A Flask app appears to be run with debug=True, which exposes the Werkzeug debugger and allows the execution of arbitrary code.

---

###  [73429ba2b1c1b3ba] Safe Filter On User Field

- **File / lines:** `app.py:24-24`
- **Source:** semgrep (rule `cyberrange-safe-filter-on-user-field`, CWE: CWE-79)
- **Severity / Confidence:** MEDIUM / MEDIUM
- **STRIDE:** Tampering — Unescaped output lets an attacker inject script that runs in another user's browser, letting the attacker tamper with that user's session or actions on the page.
- **Status:** needs_review
- **Human review:** pending

```python
{{ body|safe }}
```
**Explanation:** The Jinja2 "|safe" filter disables HTML autoescaping. If the value came from user- or author-supplied data, this enables stored XSS.


---

###  [55a3c80a25ef9468] Safe Filter On User Field

- **File / lines:** `app.py:186-186`
- **Source:** semgrep (rule `cyberrange-safe-filter-on-user-field`, CWE: CWE-79)
- **Severity / Confidence:** MEDIUM / MEDIUM
- **STRIDE:** Tampering — Unescaped output lets an attacker inject script that runs in another user's browser, letting the attacker tamper with that user's session or actions on the page.
- **Status:** needs_review
- **Human review:** pending

```python
      <div class=card>{{c.description|safe}}</div>
```
**Explanation:** The Jinja2 "|safe" filter disables HTML autoescaping. If the value came from user- or author-supplied data, this enables stored XSS.


---

_This report is produced by an automated agent and is not a substitute for human review. It does not modify, commit, or merge any code._