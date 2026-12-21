

from __future__ import annotations
from .deps import Optional, textwrap
from .finding_model import CATEGORIES, sev_label
from .rules import RULES, RULE_ORDER
from .ui import C, color, print_header, section

# ═══════════════════════════════════════════════════════════════
# EXPLAIN / RULE LIST
# ═══════════════════════════════════════════════════════════════

def list_rules_text() -> str:
    lines = [f"{'RULE':<8} {'SEV':<9} {'CATEGORY':<10} {'CWE':<9} {'ATT&CK':<10} TITLE"]
    for rid in RULE_ORDER:
        r = RULES[rid]
        lines.append(f"{rid:<8} {r['severity']:<9} {r['category']:<10} {r['cwe']:<9} {r['mitre']:<10} {r['title']}")
    lines.append(f"\n{len(RULES)} rules")
    return "\n".join(lines)

def render_rules() -> None:
    print_header(f"Rule catalogue ({len(RULES)} rules)")
    last = ""
    for rid in RULE_ORDER:
        r = RULES[rid]
        pre = rid.split("-")[0]
        if pre != last:
            section({"SSG": "SSSD core", "SSD": "SSSD domains", "NSS": "nsswitch",
                     "KRB": "krb5.conf", "RLM": "realmd", "FPM": "Permissions"}.get(pre, pre))
            last = pre
        print(f"  │ {color(rid, C.MAGENTA)} {sev_label(r['severity'])} {r['title']}")

def explain_rule(rid: str) -> Optional[str]:
    r = RULES.get(rid.strip().upper())
    if not r:
        return None
    out = [
        f"{r['id']} — {r['title']}",
        f"Severity : {r['severity']}",
        f"Category : {CATEGORIES.get(r['category'], r['category'])}",
        f"CWE      : {r['cwe']}",
        f"ATT&CK   : {r['mitre']}",
        "",
        "Why it matters:",
    ]
    out += ["  " + x for x in textwrap.wrap(r["description"], 70)]
    out += ["", "Remediation:"]
    out += ["  " + x for x in textwrap.wrap(r["fix"], 70)]
    return "\n".join(out)
