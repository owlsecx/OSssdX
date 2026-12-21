

from __future__ import annotations
from .context import Audit
from .masking import evidence_kv, is_secret_key
from .parsers import IniDoc, parse_bool
from .sssd import _LOGIN_SHELLS, _tmpish

# ═══════════════════════════════════════════════════════════════
# REALMD ANALYSIS
# ═══════════════════════════════════════════════════════════════

_REALMD_SECRET_KEYS = ("one-time-password", "one_time_password", "otp", "password",
                       "user-password", "computer-password", "admin-password", "join-password")

def audit_realmd(a: Audit, d: IniDoc) -> None:
    for sec, kv in d.sections.items():
        for k, (v, f, n) in kv.items():
            kl = k.lower()
            if (kl in _REALMD_SECRET_KEYS or is_secret_key(kl)) and v.strip():
                a.add("RLM-001", f, n, sec, evidence_kv(k, v))
            if kl in ("automatic-install", "automatic-join", "automatic_join") and parse_bool(v):
                a.add("RLM-002", f, n, sec, f"{k} = {v}")
            if kl == "manage-system" and parse_bool(v):
                a.add("RLM-003", f, n, sec, f"{k} = {v}")
            if kl == "default-home" and _tmpish(v):
                a.add("RLM-004", f, n, sec, evidence_kv(k, v))
            if kl == "default-shell" and v.strip() in _LOGIN_SHELLS:
                a.add("RLM-005", f, n, sec, evidence_kv(k, v))
            if kl == "fully-qualified-names" and parse_bool(v) is False:
                a.add("RLM-006", f, n, sec, f"{k} = {v}")
