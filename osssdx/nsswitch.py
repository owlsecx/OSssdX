

from __future__ import annotations
from .deps import Optional
from .context import Audit
from .parsers import IniDoc, NssDoc, split_list
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# NSSWITCH ANALYSIS
# ═══════════════════════════════════════════════════════════════

_REMOTE_SRCS = ("sss", "ldap", "nis", "nisplus", "winbind", "systemd", "compat")

def audit_nsswitch(a: Audit, ns: NssDoc, sssd: Optional[IniDoc]) -> None:
    sssd_domains = bool(sssd and sssd.domain_sections())
    sudo_via_sssd = bool(sssd and any((sssd.get(s, "sudo_provider") or "").lower() not in ("", "none")
                                      for s in sssd.domain_sections()))
    if sssd and not sudo_via_sssd:
        sudo_via_sssd = any((sssd.get(s, "id_provider") or "").lower() in ("ldap", "ad", "ipa")
                            and sssd.get(s, "sudo_provider") is None and
                            "sudo" in [x.lower() for x in split_list(sssd.get("sssd", "services"))]
                            for s in sssd.domain_sections())
    for db, (srcs, f, n, raw) in ns.dbs.items():
        if db in ("passwd", "group", "shadow", "gshadow") and "ldap" in srcs:
            a.add("NSS-001", f, n, db, raw)
        if db in ("automount", "netgroup", "services", "netmasks", "networks") and "ldap" in srcs:
            a.add("NSS-008", f, n, db, raw)
        if any(s in ("nis", "nisplus", "nis+") for s in srcs):
            a.add("NSS-006", f, n, db, raw)
        if db in ("passwd", "group", "shadow"):
            if "files" in srcs:
                fi = srcs.index("files")
                before = [s for s in srcs[:fi] if s in ("sss", "ldap", "nis", "nisplus", "winbind")]
                if before:
                    a.add("NSS-003", f, n, db, raw,
                          detail=RULES["NSS-003"]["description"] + " Sources before files: " + ", ".join(before))
            elif db in ("passwd", "group") and not ("compat" in srcs):
                a.add("NSS-007", f, n, db, raw)
        if db == "hosts" and "files" not in srcs:
            a.add("NSS-007", f, n, db, raw)
        if db == "sudoers":
            if "ldap" in srcs:
                a.add("NSS-005", f, n, db, raw)
            if sudo_via_sssd and "sss" not in srcs:
                a.add("NSS-004", f, n, db, raw)
    if sssd_domains:
        for db in ("passwd", "group"):
            e = ns.dbs.get(db)
            if e and "sss" not in e[0]:
                a.add("NSS-002", e[1], e[2], db, e[3])
    if sudo_via_sssd and "sudoers" not in ns.dbs:
        a.add("NSS-004", ns.file, 0, "sudoers", "no 'sudoers:' line (sudo uses files only)")
