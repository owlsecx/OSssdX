

from __future__ import annotations
from .deps import Any, Dict, List, Tuple, datetime, timezone
from .constants import __author__, __version__
from .context import Audit
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .ui import C

# ═══════════════════════════════════════════════════════════════
# SCORING
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    if score >= 97: return "A+"
    if score >= 90: return "A"
    if score >= 80: return "B"
    if score >= 70: return "C"
    if score >= 60: return "D"
    if score >= 40: return "E"
    return "F"

def grade_color(g: str) -> str:
    return {"A+": C.GREEN, "A": C.GREEN, "B": C.CYAN, "C": C.YELLOW,
            "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Tuple[int, str]:
    pen = 0
    per_rule: Dict[str, int] = {}
    for f in findings:
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeated hits of the same rule
        c = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = c + 1
        pen += p if c == 0 else max(1, p // (c + 1))
    score = max(0, 100 - pen)
    g = _letter(score)
    crit = sum(1 for f in findings if f["severity"] == "critical")
    high = sum(1 for f in findings if f["severity"] == "high")
    if crit and g in ("A+", "A", "B", "C", "D"):
        g = "E"
    elif high >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    elif high and g in ("A+", "A"):
        g = "B"
    return score, g

def _sort_key(f: Dict[str, Any]) -> Tuple[int, str, str, int]:
    return (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"])

def build_report(a: Audit, root: str = "") -> Dict[str, Any]:
    fs = sorted(a.findings, key=_sort_key)
    score, grade = compute_score(fs)
    counts = {s: 0 for s in SEVERITIES}
    for f in fs:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    doms: List[Dict[str, str]] = []
    if a.sssd:
        for s in a.sssd.domain_sections():
            doms.append({
                "domain": s.split("/", 1)[1],
                "id_provider": a.sssd.get(s, "id_provider") or "",
                "auth_provider": a.sssd.get(s, "auth_provider") or (a.sssd.get(s, "id_provider") or ""),
                "access_provider": a.sssd.get(s, "access_provider") or "(default)",
            })
    return {
        "tool": "OSssdX", "version": __version__, "author": __author__,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "root": root, "targets": a.targets, "domains": doms,
        "findings": fs, "counts": counts, "score": score, "grade": grade,
        "notes": a.notes,
    }

def filter_report(rep: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("", "info"):
        return rep
    r = dict(rep)
    r["findings"] = [f for f in rep["findings"] if sev_at_least(f["severity"], min_sev)]
    r["min_severity"] = min_sev
    return r

def exceeds(rep: Dict[str, Any], fail_on: str) -> bool:
    if not fail_on or fail_on == "none":
        return False
    return any(sev_at_least(f["severity"], fail_on) for f in rep["findings"])
