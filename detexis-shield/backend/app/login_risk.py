"""Explicit authentication context supplied by a site's server-side sensor."""

SIGNALS = {
    "auth_new_device": "Successful sign-in from an unfamiliar device",
    "auth_new_country": "Successful sign-in from an unfamiliar country",
    "auth_after_failures": "Sign-in after at least five recent account failures",
    "auth_mfa_removed": "Sign-in after recent MFA removal",
}


def login_findings(flags, status):
    if not flags or "auth_success" not in flags or not 200 <= status < 400:
        return []
    hits = [{"rule_id": key, "reason": reason, "severity": "medium",
             "cwe": "CWE-778", "owasp": "A09:2025"}
            for key, reason in SIGNALS.items() if key in flags]
    if len(hits) >= 2:
        hits.append({"rule_id": "possible_account_takeover", "severity": "high",
                     "reason": "Multiple sign-in risk signals. Verify the activity with the account owner.",
                     "cwe": "CWE-307", "owasp": "A07:2025"})
    return hits
