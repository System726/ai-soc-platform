"""
auth_config.py - who is allowed to use the SOC dashboard (the access allowlist).

Only emails that pass is_email_allowed() are permitted to register. This is the
"privilege" gate: if an email is not on the list (and its domain is not on the
domain list), registration is refused. Passwords are NOT stored here - those stay
hashed in the database (see db.py). Edit the two sets below to grant or revoke access.
"""

# Exact email addresses allowed to register / sign in.
ALLOWED_EMAILS = {
    "you@example.com",          # <-- change this to your email
    # "teammate@example.com",
}

# Optional: allow everyone at these domains (e.g. a whole team or school).
# Leave empty to require exact-email matches only.
ALLOWED_DOMAINS = {
    # "umd.edu",
}


def is_email_allowed(email: str) -> bool:
    """True if this email may access the dashboard."""
    email = (email or "").strip().lower()   
    if "@" not in email:
        return False
    if email in {e.lower() for e in ALLOWED_EMAILS}:   # exact match
        return True
    domain = email.rsplit("@", 1)[-1]                  # the part after @
    return domain in {d.lower() for d in ALLOWED_DOMAINS}
