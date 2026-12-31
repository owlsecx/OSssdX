

from __future__ import annotations
from .accepted import accepted_text
from .html_report import report_to_html
from .deps import Any, Dict, List, Path, csv, io, json, re, textwrap
from .constants import __version__, __website__
from .finding_model import SEVERITIES, _SARIF_LEVEL
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# EXPORTERS
# ═══════════════════════════════════════════════════════════════

def report_to_txt(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    w = out.write
    w("=" * 72 + "\n")
    w(f"OSssdX {__version__} — Offline SSSD / NSS / realmd Identity-Client Audit\n")
    w(f"Generated : {rep['generated']}\n")
    if rep.get("root"):
        w(f"Root      : {rep['root']}\n")
    w(f"Score     : {rep['score']}/100   Grade: {rep['grade']}\n")
    w("Counts    : " + ", ".join(f"{s}={rep['counts'].get(s, 0)}" for s in SEVERITIES) + "\n")
    w("=" * 72 + "\n\nInputs:\n")
    for t in rep["targets"]:
        w(f"  - {t['kind']:<9} {t['path']}\n")
    if rep.get("domains"):
        w("\nSSSD domains:\n")
        for d in rep["domains"]:
            w(f"  - {d['domain']}: id={d['id_provider']} auth={d['auth_provider']} access={d['access_provider']}\n")
    w(f"\nFindings ({len(rep['findings'])}):\n")
    for i, f in enumerate(rep["findings"], 1):
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        w(f"\n[{i}] {f['severity'].upper()} {f['rule']} — {f['title']}\n")
        w(f"    Location : {loc}" + (f" [{f['section']}]" if f["section"] else "") + "\n")
        if f["evidence"]:
            w(f"    Evidence : {f['evidence']}\n")
        w(f"    Mapping  : {f['cwe']} | ATT&CK {f['mitre']}\n")
        for ln in textwrap.wrap(f["detail"], 66):
            w(f"    {ln}\n")
        for j, ln in enumerate(textwrap.wrap(f["fix"], 66)):
            w(("    Fix      : " if j == 0 else "               ") + ln + "\n")
    if rep.get("notes"):
        w("\nNotes:\n")
        for n in rep["notes"]:
            w(f"  - {n}\n")
    w("\n-- " + __website__ + "\n")
    return out.getvalue() + accepted_text(rep)

def _md_escape(s: str) -> str:
    return str(s).replace("|", "\\|").replace("\n", " ")

def report_to_md(rep: Dict[str, Any]) -> str:
    L: List[str] = []
    L.append("# OSssdX Identity-Client Audit")
    L.append("")
    L.append(f"*Generated {rep['generated']} by OSssdX {__version__} ({__website__})*")
    L.append("")
    L.append(f"**Score:** {rep['score']}/100 &nbsp; **Grade:** {rep['grade']}")
    L.append("")
    L.append("| Severity | Count |")
    L.append("|---|---|")
    for s in SEVERITIES:
        L.append(f"| {s} | {rep['counts'].get(s, 0)} |")
    L.append("")
    L.append("## Inputs")
    L.append("")
    for t in rep["targets"]:
        L.append(f"- `{t['kind']}` — `{t['path']}`")
    if rep.get("domains"):
        L.append("")
        L.append("## SSSD domains")
        L.append("")
        L.append("| Domain | id_provider | auth_provider | access_provider |")
        L.append("|---|---|---|---|")
        for d in rep["domains"]:
            L.append(f"| {_md_escape(d['domain'])} | {d['id_provider']} | {d['auth_provider']} | {d['access_provider']} |")
    L.append("")
    L.append("## Findings")
    L.append("")
    L.append("| Sev | Rule | Title | Location | Evidence | CWE | ATT&CK |")
    L.append("|---|---|---|---|---|---|---|")
    for f in rep["findings"]:
        loc = f["file"] + (f":{f['line']}" if f["line"] else "")
        L.append(f"| {f['severity']} | {f['rule']} | {_md_escape(f['title'])} | `{_md_escape(loc)}` | "
                 f"{_md_escape(f['evidence'])} | {f['cwe']} | {f['mitre']} |")
    L.append("")
    L.append("## Remediation")
    L.append("")
    done = set()
    for f in rep["findings"]:
        if f["rule"] in done:
            continue
        done.add(f["rule"])
        L.append(f"### {f['rule']} — {f['title']}")
        L.append("")
        L.append(f["detail"])
        L.append("")
        L.append(f"**Fix:** {f['fix']}")
        L.append("")
    if rep.get("notes"):
        L.append("## Notes")
        L.append("")
        for n in rep["notes"]:
            L.append(f"- {_md_escape(n)}")
    return "\n".join(L) + "\n" + accepted_text(rep, "md")

def report_to_json(rep: Dict[str, Any]) -> str:
    return json.dumps(rep, indent=2, ensure_ascii=False)

def report_to_csv(rep: Dict[str, Any]) -> str:
    out = io.StringIO()
    wr = csv.writer(out)
    cols = ["rule", "severity", "category", "title", "file", "line", "section",
            "evidence", "cwe", "mitre", "fix"]
    wr.writerow(cols)
    for f in rep["findings"]:
        wr.writerow([f[c] for c in cols])
    return out.getvalue()

def report_to_sarif(rep: Dict[str, Any]) -> str:
    used = sorted({f["rule"] for f in rep["findings"]})
    rules = []
    for rid in used:
        r = RULES[rid]
        tags = ["security", r["category"]]
        if r["cwe"] and r["cwe"] != "-":
            tags.append("external/cwe/" + r["cwe"].lower())
        if r["mitre"] and r["mitre"] != "-":
            tags.append("mitre-attack/" + r["mitre"])
        rules.append({
            "id": rid,
            "name": re.sub(r"[^A-Za-z0-9]+", "", r["title"].title())[:60] or rid,
            "shortDescription": {"text": r["title"]},
            "fullDescription": {"text": r["description"]},
            "help": {"text": r["fix"]},
            "defaultConfiguration": {"level": _SARIF_LEVEL[r["severity"]]},
            "properties": {"tags": tags, "security-severity":
                           {"critical": "9.5", "high": "7.5", "medium": "5.0",
                            "low": "3.0", "info": "1.0"}[r["severity"]]},
        })
    results = []
    for f in rep["findings"]:
        loc: Dict[str, Any] = {"artifactLocation": {"uri": Path(f["file"]).as_posix() if f["file"] else "unknown"}}
        if f["line"]:
            loc["region"] = {"startLine": f["line"]}
        results.append({
            "ruleId": f["rule"],
            "ruleIndex": used.index(f["rule"]),
            "level": _SARIF_LEVEL.get(f["severity"], "note"),
            "message": {"text": f["title"] + (f" — {f['evidence']}" if f["evidence"] else "")},
            "locations": [{"physicalLocation": loc}],
            "properties": {"severity": f["severity"], "cwe": f["cwe"], "mitre": f["mitre"]},
        })
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "OSssdX", "version": __version__,
                                "informationUri": f"https://{__website__}", "rules": rules}},
            "results": results,
            "properties": {"score": rep["score"], "grade": rep["grade"]},
        }],
    }
    return json.dumps(doc, indent=2)

EXPORTERS = {
    "txt": (report_to_txt, ".txt"), "md": (report_to_md, ".md"),
    "json": (report_to_json, ".json"), "csv": (report_to_csv, ".csv"),
    "sarif": (report_to_sarif, ".sarif"),
    "html": (report_to_html, ".html"),
}
