

from __future__ import annotations
from .deps import List, Optional, Path, argparse, sys, traceback
from .config import CONFIG
from .constants import __version__
from .demo import run_demo
from .discovery import run_audit, run_root
from .explain import explain_rule, list_rules_text
from .export import EXPORTERS, report_to_txt
from .finding_model import SEVERITIES
from .menu import main_menu
from .render import render_report
from .scoring import exceeds, filter_report
from .templates import TEMPLATES, render_template
from . import ui
from .ui import C, color

# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OSssdX --scan                                audit the live host (/etc, /var/lib/sss)
  OSssdX --root /mnt/image                     audit an offline root filesystem
  OSssdX --sssd sssd.conf --nsswitch nsswitch.conf --krb5 krb5.conf
  OSssdX --root / --min-severity medium --fail-on high
  OSssdX --root / --format sarif -o osssdx.sarif
  OSssdX --list-rules | OSssdX --explain SSD-020
  OSssdX --template sssd-ad > sssd.conf
  OSssdX --demo                                self-test (exit 3 on missed detection)

exit codes: 0 ok, 1 error, 2 --fail-on threshold hit, 3 demo failure
"""

def _emit(text: str, out: Optional[str]) -> int:
    if not out:
        sys.stdout.write(text if text.endswith("\n") else text + "\n")
        return 0
    try:
        p = Path(out).expanduser()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        print(f"[+] Written {p} ({p.stat().st_size:,} bytes)", file=sys.stderr)
        return 0
    except OSError as e:
        print(f"[!] Cannot write {out}: {e}", file=sys.stderr)
        return 1

def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="OSssdX",
        description="OSssdX — offline SSSD / nsswitch / krb5 / realmd identity-client "
                    "configuration auditor (read-only).",
        epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter)
    g = ap.add_argument_group("inputs")
    g.add_argument("--sssd", metavar="FILE", action="append", help="sssd.conf or conf.d snippet (repeatable)")
    g.add_argument("--nsswitch", metavar="FILE", help="nsswitch.conf")
    g.add_argument("--krb5", metavar="FILE", action="append", help="krb5.conf or snippet (repeatable)")
    g.add_argument("--realmd", metavar="FILE", help="realmd.conf")
    g.add_argument("--keytab", metavar="FILE", help="keytab to permission-check")
    g.add_argument("--cache-dir", metavar="DIR", help="SSSD cache dir to permission-check")
    g.add_argument("--root", metavar="DIR", help="auto-discover configuration below DIR")
    g.add_argument("--scan", action="store_true", help="auto-discover on the live host (same as --root /)")
    o = ap.add_argument_group("output")
    o.add_argument("--format", "-f", choices=list(EXPORTERS.keys()) + ["text"], default="text",
                   help="output format (default: coloured text)")
    o.add_argument("-o", "--output", metavar="FILE", help="write report to FILE")
    o.add_argument("--min-severity", choices=SEVERITIES, default=None, help="hide findings below this")
    o.add_argument("--fail-on", choices=SEVERITIES + ["none"], default=None,
                   help="exit 2 if any finding at/above this severity")
    o.add_argument("--no-perms", action="store_true", help="skip file permission checks")
    o.add_argument("--brief", action="store_true", help="text output without details")
    o.add_argument("--score", action="store_true", help="print only score and grade")
    o.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    m = ap.add_argument_group("misc")
    m.add_argument("--list-rules", action="store_true", help="list all rules")
    m.add_argument("--explain", metavar="RULE", help="explain a rule")
    m.add_argument("--template", choices=list(TEMPLATES.keys()), help="print a hardened template")
    m.add_argument("--demo", action="store_true", help="run built-in self-test")
    m.add_argument("--version", action="version", version=f"OSssdX {__version__} — Professional Edition")
    return ap

def cli_main(argv: Optional[List[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    if args.no_color:
        ui._NO_COLOR = True
    if args.list_rules:
        print(list_rules_text())
        return 0
    if args.explain:
        t = explain_rule(args.explain)
        if not t:
            print(f"[!] Unknown rule: {args.explain}", file=sys.stderr)
            return 1
        print(t)
        return 0
    if args.template:
        sys.stdout.write(render_template(args.template))
        return 0
    if args.demo:
        return run_demo(verbose=True)
    perms = None if not args.no_perms else False
    if args.root or args.scan:
        root = args.root or "/"
        if not Path(root).expanduser().is_dir():
            print(f"[!] Not a directory: {root}", file=sys.stderr)
            return 1
        rep = run_root(str(Path(root).expanduser()), perms)
        # explicit files override / extend discovery
        if args.sssd or args.nsswitch or args.krb5 or args.realmd:
            print("[*] Explicit file arguments ignored when --root/--scan is used.", file=sys.stderr)
    elif args.sssd or args.nsswitch or args.krb5 or args.realmd:
        for p in (args.sssd or []) + (args.krb5 or []) + [x for x in (args.nsswitch, args.realmd) if x]:
            if not Path(p).expanduser().is_file():
                print(f"[!] File not found: {p}", file=sys.stderr)
                return 1
        rep = run_audit(args.sssd, args.nsswitch, args.krb5, args.realmd,
                        args.keytab, args.cache_dir, perms)
    else:
        build_parser().print_help()
        return 1
    rep = filter_report(rep, args.min_severity or str(CONFIG.get("min_severity", "info")))
    fail_on = args.fail_on or str(CONFIG.get("fail_on", "none"))
    if args.score:
        rc = _emit(f"score={rep['score']} grade={rep['grade']} findings={len(rep['findings'])}", args.output)
    elif args.format == "text":
        if args.output:
            rc = _emit(report_to_txt(rep), args.output)
        else:
            render_report(rep, verbose=not args.brief)
            rc = 0
    else:
        rc = _emit(EXPORTERS[args.format][0](rep), args.output)
    if rc:
        return rc
    if exceeds(rep, fail_on):
        print(f"[!] Findings at or above '{fail_on}' present — exit 2", file=sys.stderr)
        return 2
    return 0
