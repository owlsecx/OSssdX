

from __future__ import annotations
from .deps import Dict, List
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# SEVERITY MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info"]
_SEV_RANK: Dict[str, int] = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

_SEV_PENALTY: Dict[str, int] = {
    "critical": 25, "high": 12, "medium": 6, "low": 2, "info": 0,
}

_SEV_COLOR: Dict[str, str] = {
    "critical": C.RED + C.BOLD, "high": C.RED, "medium": C.ORANGE,
    "low": C.YELLOW, "info": C.BLUE,
}

_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]",
}

_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning",
    "low": "note", "info": "note",
}

def sev_label(sev: str) -> str:
    return color(f"{_SEV_ICON.get(sev, '[?]')} {sev.upper():<8}", _SEV_COLOR.get(sev, C.WHITE))

def sev_at_least(sev: str, minimum: str) -> bool:
    return _SEV_RANK.get(sev, 0) >= _SEV_RANK.get(minimum, 0)

CATEGORIES: Dict[str, str] = {
    "sssd-core":  "SSSD core / services",
    "transport":  "LDAP transport & TLS",
    "secrets":    "Credentials & secrets",
    "cache":      "Offline cache & credential caching",
    "access":     "Access control",
    "exposure":   "Directory exposure / DoS",
    "homedir":    "Home directory & shell",
    "logging":    "Logging",
    "certmap":    "Smart-card / certificate mapping",
    "nss":        "nsswitch.conf",
    "kerberos":   "Kerberos client (krb5.conf)",
    "realmd":     "realmd",
    "perms":      "File permissions",
}
