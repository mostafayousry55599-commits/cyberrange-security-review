




from __future__ import annotations

from security_agent.schema import Finding
from security_agent.security_references import threat_model_context


_CWE_MAP: dict[str, tuple[list[str], str]] = {
    "CWE-89": (["Tampering", "Information Disclosure"],
               "Unsanitized input reaches a SQL query, so an attacker can alter the "
               "query's logic (Tampering) and potentially read data they should not "
               "have access to (Information Disclosure)."),
    "CWE-79": (["Tampering"],
               "Unescaped output lets an attacker inject script that runs in another "
               "user's browser, letting the attacker tamper with that user's session "
               "or actions on the page."),
    "CWE-1336": (["Tampering", "Elevation of Privilege"],
                 "Rendering attacker-influenced text as a template lets an attacker run "
                 "template expressions on the server, which can tamper with server state "
                 "or escalate to code execution."),
    "CWE-22": (["Information Disclosure", "Tampering"],
               "A path built from user input without containment lets an attacker read "
               "(or in some routes, write) files outside the intended directory."),
    "CWE-798": (["Spoofing"],
                "A predictable or hardcoded secret lets an attacker forge tokens/sessions "
                "and impersonate (spoof) another identity if the real secret is never set."),
    "CWE-269": (["Elevation of Privilege"],
                "A privilege field is written from user input without checking the "
                "caller's own role, letting any user grant themselves higher privileges."),
    "CWE-489": (["Information Disclosure", "Elevation of Privilege"],
                "An interactive debugger exposed outside local development can both leak "
                "internal state and allow arbitrary code execution."),
}

_KEYWORD_MAP: dict[str, tuple[list[str], str]] = {
    "sql": _CWE_MAP["CWE-89"],
    "xss": _CWE_MAP["CWE-79"],
    "script": _CWE_MAP["CWE-79"],
    "template": _CWE_MAP["CWE-1336"],
    "traversal": _CWE_MAP["CWE-22"],
    "secret": _CWE_MAP["CWE-798"],
    "credential": _CWE_MAP["CWE-798"],
    "privilege": _CWE_MAP["CWE-269"],
    "role": _CWE_MAP["CWE-269"],
    "debug": _CWE_MAP["CWE-489"],
}

_DEFAULT = (["Tampering"],
            "No specific STRIDE rule matched this finding's CWE or keywords; "
            "defaulted to Tampering as the most common category for a code-level "
            "finding. A human reviewer should confirm or correct this.")


_DEPENDENCY = (["Information Disclosure", "Denial of Service", "Tampering"],
               "This is a known CVE in a third-party dependency, not an application "
               "code pattern, so the specific STRIDE impact depends on the CVE itself. "
               "Listed broadly until a human reads the CVE description.")


def apply_stride(finding: Finding) -> None:
    # The project DFD assumptions/triage are loaded as supporting context.
    # The concrete category still comes from the finding CWE/rule below; the
    # DFD baseline is not treated as proof or as an automatic finding source.
    dfd_context = threat_model_context().lower()
    if finding.source == "pip-audit" or finding.rule_id.startswith(("PYSEC", "GHSA", "CVE")):
        categories, reason = _DEPENDENCY
    elif finding.cwe and finding.cwe in _CWE_MAP:
        categories, reason = _CWE_MAP[finding.cwe]
    else:
        title_l = finding.title.lower()
        match = next((v for k, v in _KEYWORD_MAP.items() if k in title_l), None)
        categories, reason = match or _DEFAULT

    if "sqlite" in dfd_context and "local" in dfd_context:
        reason += " Project DFD context assumes a local Flask/SQLite deployment; " \
                  "remote-database network threats should not be inferred without evidence."
    finding.stride = categories
    finding.stride_reasoning = reason
