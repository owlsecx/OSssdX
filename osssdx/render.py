

from __future__ import annotations
from .accepted import accepted_text
from .deps import Any, Dict, List
from .finding_model import CATEGORIES, SEVERITIES, _SEV_COLOR, sev_label
from .scoring import grade_color
from .ui import C, color, hint, ok, print_header, section, table, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# RENDERING
# ═══════════════════════════════════════════════════════════════

def score_bar(score: int, width: int = 20) -> str:
    filled = int(width * score / 100)
    clr = C.GREEN if score >= 80 else C.YELLOW if score >= 60 else C.RED
    return color("█" * filled, clr) + color("░" * (width - filled), C.DIM)

def render_targets(rep: Dict[str, Any]) -> None:
    section("Inputs")
    if not rep["targets"]:
        warn("No configuration files were audited.")
    for t in rep["targets"]:
        kind = f"{t['kind']:<9}"
        print(f"  │ {color(kind, C.CYAN)} {color(t['path'], C.WHITE)}")
    if rep.get("domains"):
        section("SSSD domains")
        table(["Domain", "id", "auth", "access"],
              [[d["domain"], d["id_provider"], d["auth_provider"], d["access_provider"]]
               for d in rep["domains"]])

def render_findings(rep: Dict[str, Any], verbose: bool = True) -> None:
    section(f"Findings ({len(rep['findings'])})")
    if not rep["findings"]:
        ok("No findings at or above the selected severity.")
        return
    for f in rep["findings"]:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        sec = f" [{f['section']}]" if f["section"] else ""
        print(f"  {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)}  {color(f['title'], C.WHITE + C.BOLD)}")
        print(f"      {color('at', C.DIM)} {color(loc, C.CYAN)}{color(sec, C.DIM)}")
        if f["evidence"]:
            print(f"      {color('evidence:', C.DIM)} {color(f['evidence'], C.YELLOW)}")
        if verbose:
            wrap_print(f["detail"], 6, C.DIM)
            print(f"      {color('map:', C.DIM)} {color(f['cwe'], C.BLUE)}  {color('ATT&CK ' + f['mitre'], C.BLUE)}")
            wrap_print("fix: " + f["fix"], 6, C.GREEN)
        print()

def render_summary(rep: Dict[str, Any]) -> None:
    section("Summary")
    c = rep["counts"]
    parts = [color(f"{s}:{c.get(s, 0)}", _SEV_COLOR[s]) for s in SEVERITIES]
    print("  │ " + "  ".join(parts))
    g = rep["grade"]
    print(f"  │ Score {score_bar(rep['score'])} {color(str(rep['score']) + '/100', C.WHITE + C.BOLD)}"
          f"   Grade {color(g, grade_color(g) + C.BOLD)}")
    cats: Dict[str, int] = {}
    for f in rep["findings"]:
        cats[f["category"]] = cats.get(f["category"], 0) + 1
    if cats:
        print("  │")
        for k, v in sorted(cats.items(), key=lambda x: -x[1]):
            print(f"  │ {CATEGORIES.get(k, k):<36} {color('■' * min(v, 30), C.CYAN)} {v}")
    for n in rep.get("notes", [])[:15]:
        hint(n)

def render_report(rep: Dict[str, Any], verbose: bool = True) -> None:
    print_header("OSssdX — Identity Client Audit")
    render_targets(rep)
    render_findings(rep, verbose)
    render_summary(rep)
    print(accepted_text(rep), end="")

def top_actions(rep: Dict[str, Any], n: int = 5) -> List[Dict[str, Any]]:
    seen = set()
    out = []
    for f in rep["findings"]:
        if f["rule"] in seen or f["severity"] == "info":
            continue
        seen.add(f["rule"])
        out.append(f)
        if len(out) >= n:
            break
    return out
