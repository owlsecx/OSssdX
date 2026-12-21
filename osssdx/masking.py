

from __future__ import annotations
from .deps import os, re
from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# SECRET MASKING
# ═══════════════════════════════════════════════════════════════

_SECRET_KEY_RE = re.compile(
    r"(authtok|password|passwd|secret|one[-_]?time|(?:^|[_-])otp(?:$|[_-])|"
    r"(?:^|[_-])pin(?:$|[_-])|credential|token)", re.I)

def is_secret_key(key: str) -> bool:
    k = key.lower()
    if k in ("ldap_default_authtok_type", "ldap_pwd_policy", "pam_pwd_expiration_warning",
             "krb5_store_password_if_offline", "ldap_chpass_uri", "chpass_provider",
             "ldap_chpass_update_last_change", "password_expiry_warning",
             "ldap_auth_disable_tls_never_use_in_production", "pam_cert_auth",
             "ldap_user_ssh_public_key", "ldap_pwmodify_mode", "pam_account_expired_message",
             "ldap_user_authorized_service", "token_name"):
        return False
    return bool(_SECRET_KEY_RE.search(k))

def mask_value(value: str) -> str:
    if CONFIG.get("show_pass") and os.environ.get("OSSSDX_UNMASK") == "1":
        return value
    v = value.strip()
    if not v:
        return "<empty>"
    return f"****({len(v)} chars)"

def evidence_kv(key: str, value: str) -> str:
    if is_secret_key(key):
        return f"{key} = {mask_value(value)}"
    v = value if len(value) <= 160 else value[:157] + "..."
    return f"{key} = {v}"
