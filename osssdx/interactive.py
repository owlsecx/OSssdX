

from __future__ import annotations
from .compare import DIFF_FORMATS, compare_reports, read_report, render_diff
from .recognise import why_unknown
from .accepted import load_accepted
from .accepted import apply_accepted
from .deps import Any, Dict, Optional, Path
from .config import CONFIG, _CONFIG_FILE, _DEFAULT_CONFIG, save_config
from .constants import __author__, __license__, __version__, __website__
from .demo import run_demo
from .discovery import discover_root, run_audit, run_root
from .explain import explain_rule, render_rules
from .export import report_to_txt
from .finding_model import SEVERITIES, _SEV_PENALTY, sev_label
from .render import render_report, top_actions
from .rules import RULES
from .save import offer_clipboard, offer_export, offer_save
from .scoring import filter_report
from .templates import TEMPLATES, render_template
from .ui import C, ask, color, confirm, err, hint, info, menu_choice, ok, print_header, section, spinner_run, warn, wrap_print

# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

_LAST: Dict[str, Any] = {"report": None}

def _remember(rep: Dict[str, Any]) -> None:
    _LAST["report"] = rep

def _ask_path(prompt: str, default: str = "") -> Optional[str]:
    p = ask(prompt, default).strip().strip("'\"")
    if not p:
        err("No path entered.")
        return None
    pp = Path(p).expanduser()
    if not pp.exists():
        err(f"Not found: {pp}")
        return None
    return str(pp)

def _without_accepted(rep: Dict[str, Any]) -> Dict[str, Any]:
    """Leave out what the list of the settings accepts."""
    if CONFIG.get("accept_file"):
        try:
            rep = apply_accepted(rep, load_accepted(CONFIG["accept_file"]))
        except (OSError, ValueError) as e:
            err("Accepted list not used: " + str(e))
    return rep


def _show_and_offer(rep: Dict[str, Any]) -> None:
    unknown = [(t["path"], why_unknown(t["path"])) for t in rep["targets"]]
    if not rep["targets"] or any(why for _, why in unknown):
        err("Not graded: " + ("; ".join(f"{p}: {why}" for p, why in unknown if why) or "no configuration found"))
        return
    rep = _without_accepted(rep)
    rep = filter_report(rep, str(CONFIG.get("min_severity", "info")))
    _remember(rep)
    render_report(rep, verbose=True)
    acts = top_actions(rep)
    if acts:
        section("Top actions")
        for i, f in enumerate(acts, 1):
            print(f"  │ {color(str(i) + '.', C.CYAN)} {color(f['rule'], C.MAGENTA)} {f['fix'][:90]}")
    offer_export(rep)
    offer_clipboard(report_to_txt(rep))

def module_scan_root() -> None:
    print_header("Auto-discover & audit a root filesystem")
    hint("Use '/' for the live host or a mounted image / extracted tree (offline, read-only).")
    root = _ask_path("Root directory", str(CONFIG.get("last_root", "/")))
    if not root:
        return
    CONFIG["last_root"] = root
    found = discover_root(root)
    section("Discovered")
    for k in ("sssd", "nsswitch", "krb5", "realmd", "keytab", "cache_dir"):
        v = found[k]
        if isinstance(v, list):
            v = ", ".join(v) if v else ""
        print(f"  │ {k:<10} {color(v or '— not found', C.WHITE if v else C.DIM)}")
    rep = spinner_run(lambda: run_root(root), "auditing")
    _show_and_offer(rep)

def module_sssd() -> None:
    print_header("Audit sssd.conf")
    p = _ask_path("Path to sssd.conf", "/etc/sssd/sssd.conf")
    if not p:
        return
    files = [p]
    cd = Path(p).parent / "conf.d"
    if cd.is_dir() and confirm(f"Merge snippets from {cd}?", True):
        files += [str(x) for x in sorted(cd.glob("*.conf"))]
    rep = spinner_run(lambda: run_audit(sssd=files), "auditing")
    _show_and_offer(rep)

def module_nsswitch() -> None:
    print_header("Audit nsswitch.conf")
    p = _ask_path("Path to nsswitch.conf", "/etc/nsswitch.conf")
    if not p:
        return
    s = ask("Optional sssd.conf for cross-checks (blank = none)", "")
    sssd = [str(Path(s).expanduser())] if s and Path(s).expanduser().exists() else []
    rep = run_audit(sssd=sssd, nsswitch=p, check_perms=False)
    if sssd:
        rep = dict(rep)
        rep["findings"] = [f for f in rep["findings"] if f["rule"].startswith("NSS")]
    _show_and_offer(rep)

def module_krb5() -> None:
    print_header("Audit krb5.conf (client)")
    p = _ask_path("Path to krb5.conf", "/etc/krb5.conf")
    if not p:
        return
    files = [p]
    d = Path(p).parent / "krb5.conf.d"
    if d.is_dir() and confirm(f"Include {d}?", True):
        files += [str(x) for x in sorted(d.iterdir()) if x.is_file()]
    rep = run_audit(krb5=files)
    _show_and_offer(rep)

def module_realmd() -> None:
    print_header("Audit realmd.conf")
    p = _ask_path("Path to realmd.conf", "/etc/realmd.conf")
    if not p:
        return
    rep = run_audit(realmd=p)
    _show_and_offer(rep)

def module_custom() -> None:
    print_header("Custom file set")
    hint("Leave any path blank to skip that file.")
    vals: Dict[str, str] = {}
    for k, dflt in (("sssd", "/etc/sssd/sssd.conf"), ("nsswitch", "/etc/nsswitch.conf"),
                    ("krb5", "/etc/krb5.conf"), ("realmd", "/etc/realmd.conf")):
        v = ask(f"{k} path", "").strip().strip("'\"")
        if v:
            pv = Path(v).expanduser()
            if pv.exists():
                vals[k] = str(pv)
            else:
                warn(f"{pv} not found — skipped")
    if not vals:
        err("Nothing to audit.")
        return
    rep = spinner_run(lambda: run_audit(
        sssd=[vals["sssd"]] if "sssd" in vals else [], nsswitch=vals.get("nsswitch"),
        krb5=[vals["krb5"]] if "krb5" in vals else [], realmd=vals.get("realmd")), "auditing")
    _show_and_offer(rep)

def module_last() -> None:
    print_header("Last report")
    rep = _LAST.get("report")
    if not rep:
        warn("No audit has been run in this session.")
        return
    render_report(rep, verbose=False)
    offer_export(rep)

def module_templates() -> None:
    print_header("Hardened configuration templates")
    keys = list(TEMPLATES.keys())
    opts = {str(i): TEMPLATES[k][0] for i, k in enumerate(keys, 1)}
    ch = menu_choice(opts, "Template")
    if not ch:
        return
    key = keys[int(ch) - 1]
    text = render_template(key)
    print()
    for ln in text.splitlines():
        clr = C.DIM if ln.startswith("#") else C.GREEN if ln.startswith("[") else C.WHITE
        print("  " + color(ln, clr))
    offer_save(text, TEMPLATES[key][1] + ".osssdx-hardened")
    offer_clipboard(text)

def module_rules() -> None:
    render_rules()
    print()
    rid = ask("Explain a rule (ID, blank = back)", "")
    if rid:
        t = explain_rule(rid)
        if t:
            print()
            for ln in t.splitlines():
                print("  " + ln)
        else:
            err(f"Unknown rule '{rid}'.")

def module_demo() -> None:
    run_demo(verbose=True)

def module_compare() -> None:
    print_header("Compare two reports")
    info("Two JSON reports of OSssdX; a line that only moved is no difference.")
    old = ask("Older report")
    new = ask("Newer report") if old else ""
    if not new:
        err("No path entered.")
        return
    try:
        diff = compare_reports(read_report(old), read_report(new))
    except (OSError, ValueError) as e:
        err(str(e))
        return
    render_diff(diff)
    offer_save(DIFF_FORMATS["html"](diff), "osssdx-comparison.html")


def module_settings() -> None:
    print_header("Settings")
    keys = list(_DEFAULT_CONFIG.keys())
    for i, k in enumerate(keys, 1):
        print(f"  {color('[' + str(i) + ']', C.GREEN)} {k:<22} {color(str(CONFIG.get(k)), C.CYAN)}")
    print()
    hint(f"Config file: {_CONFIG_FILE}")
    ch = ask("Number to change (blank = back)", "")
    if not ch:
        return
    try:
        k = keys[int(ch) - 1]
    except (ValueError, IndexError):
        err("Invalid choice.")
        return
    cur = CONFIG[k]
    if isinstance(cur, bool):
        CONFIG[k] = not cur
    else:
        v = ask(f"New value for {k}", str(cur))
        try:
            if isinstance(cur, int):
                CONFIG[k] = int(v)
            elif isinstance(cur, float):
                CONFIG[k] = float(v)
            else:
                if k in ("min_severity", "fail_on") and v not in SEVERITIES + ["none"]:
                    err("Must be one of: " + ", ".join(SEVERITIES + ["none"]))
                    return
                CONFIG[k] = v
        except ValueError:
            err("Invalid value.")
            return
    if save_config(CONFIG):
        ok(f"{k} = {CONFIG[k]} (saved)")

def module_about() -> None:
    print_header("About OSssdX")
    print()
    info(f"Version : {__version__} — Professional Edition")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scope")
    wrap_print("OSssdX audits the Linux identity *client* stack offline: SSSD domains and "
               "responders, nsswitch.conf source ordering, the Kerberos client krb5.conf and "
               "realmd join settings. It never contacts a directory, KDC or DNS server and never "
               "modifies files. Secrets found in configuration are always masked in output.")
    section("Severity penalties")
    for s in SEVERITIES:
        print(f"  │ {sev_label(s)} {color('■' * (_SEV_PENALTY[s] // 2), C.CYAN)} -{_SEV_PENALTY[s]}")
    hint("Any critical caps the grade at E; ≥3 high findings cap it at D.")
    hint("Companion tools: OPamAudit (PAM), OLdapX (LDAP server), OAD (AD recon).")
