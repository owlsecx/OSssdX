

from __future__ import annotations
from .deps import List, Optional, Tuple, re
from .config import CONFIG
from .context import Audit
from .parsers import KrbDoc, parse_bool, parse_int, parse_krb_duration
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# KRB5 ANALYSIS
# ═══════════════════════════════════════════════════════════════

_WEAK_ENCTYPE_RE = re.compile(
    r"\b(des[\w-]*|des3[\w-]*|arcfour[\w-]*|rc4[\w-]*|des-cbc-crc|des-cbc-md5|"
    r"camellia128-cts-cmac|DEFAULT|-?des|1des)\b", re.I)

def _weak_enctypes(v: str) -> List[str]:
    out = []
    for tok in re.split(r"[\s,]+", v.strip()):
        t = tok.lower()
        if not t or t.startswith("-"):
            continue
        if t.startswith(("des", "arcfour", "rc4", "des3")) or t in ("des", "rc4", "1des"):
            out.append(tok)
    return out

def audit_krb5(a: Audit, k: KrbDoc, referenced: bool = True) -> None:
    def lib(key: str) -> Optional[Tuple[str, str, int]]:
        return k.get("libdefaults", key)
    e = lib("allow_weak_crypto")
    if e and parse_bool(e[0]):
        a.add("KRB-001", e[1], e[2], "libdefaults", "allow_weak_crypto = true")
    for key in ("permitted_enctypes", "default_tkt_enctypes", "default_tgs_enctypes",
                "supported_enctypes"):
        for s, p, v, f, n in k.find(key):
            weak = _weak_enctypes(v)
            if weak:
                a.add("KRB-002", f, n, s + ("/" + p if p else ""), f"{key} = {v}",
                      detail=RULES["KRB-002"]["description"] + " Weak: " + ", ".join(weak))
    e = lib("dns_canonicalize_hostname")
    if e and e[0].strip().lower() in ("true", "yes", "1"):
        a.add("KRB-003", e[1], e[2], "libdefaults", f"dns_canonicalize_hostname = {e[0]}")
    e = lib("rdns")
    if e is None:
        if k.entries:
            a.add("KRB-004", k.files[0] if k.files else "", 0, "libdefaults",
                  "rdns not set (defaults to true)", severity="info")
    elif parse_bool(e[0]):
        a.add("KRB-004", e[1], e[2], "libdefaults", "rdns = true")
    e = lib("forwardable")
    if e and parse_bool(e[0]):
        a.add("KRB-005", e[1], e[2], "libdefaults", "forwardable = true")
    e = lib("ticket_lifetime")
    if e:
        s = parse_krb_duration(e[0])
        if s is not None and s > int(CONFIG.get("max_ticket_h", 24)) * 3600:
            a.add("KRB-006", e[1], e[2], "libdefaults", f"ticket_lifetime = {e[0]}")
    e = lib("renew_lifetime")
    if e:
        s = parse_krb_duration(e[0])
        if s is not None and s > int(CONFIG.get("max_renew_days", 7)) * 86400:
            a.add("KRB-006", e[1], e[2], "libdefaults", f"renew_lifetime = {e[0]}")
    e = lib("dns_lookup_realm")
    if e and parse_bool(e[0]):
        a.add("KRB-007", e[1], e[2], "libdefaults", "dns_lookup_realm = true")
    pk_any = [x for x in k.entries if x[2].startswith("pkinit_")]
    if pk_any:
        anchors = [x for x in pk_any if x[2] == "pkinit_anchors"]
        crl = [x for x in pk_any if x[2] == "pkinit_require_crl_checking"]
        f, n = pk_any[0][4], pk_any[0][5]
        if not anchors:
            a.add("KRB-008", f, n, pk_any[0][0], "pkinit_* configured without pkinit_anchors")
        for x in crl:
            if parse_bool(x[3]) is False:
                a.add("KRB-008", x[4], x[5], x[0], "pkinit_require_crl_checking = false")
    e = lib("default_ccache_name")
    if e and re.match(r"(FILE:)?/(tmp|var/tmp|dev/shm)/", e[0].strip(), re.I):
        a.add("KRB-009", e[1], e[2], "libdefaults", f"default_ccache_name = {e[0]}")
    e = lib("verify_ap_req_nofail")
    if e and parse_bool(e[0]) is False:
        a.add("KRB-010", e[1], e[2], "libdefaults", "verify_ap_req_nofail = false")
    e = lib("clockskew")
    if e:
        s = parse_krb_duration(e[0])
        if s is not None and s > int(CONFIG.get("max_clockskew_s", 300)):
            a.add("KRB-011", e[1], e[2], "libdefaults", f"clockskew = {e[0]}")
    if k.entries and lib("default_realm") is None:
        a.add("KRB-012", k.files[0] if k.files else "", 0, "libdefaults", "default_realm not set")
    e = lib("udp_preference_limit")
    if e:
        v = parse_int(e[0])
        if v is not None and v > 1:
            a.add("KRB-013", e[1], e[2], "libdefaults", f"udp_preference_limit = {e[0]}")
    if not referenced:
        a.notes.append("krb5.conf audited although no SSSD domain references Kerberos.")
