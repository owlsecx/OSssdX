

from __future__ import annotations
from .interactive import module_compare
from .deps import sys, time
from .constants import __website__
from .interactive import module_about, module_custom, module_demo, module_krb5, module_last, module_nsswitch, module_realmd, module_rules, module_scan_root, module_settings, module_sssd, module_templates
from .ui import C, _NO_COLOR, banner, clear, color, err, pause, terminal_width, warn

# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Scan Root / Host",    "auto-discover sssd, nss, krb5, realmd"),
    ("2",  C.GREEN,   "Audit sssd.conf",     "domains, TLS, cache, access control"),
    ("3",  C.CYAN,    "Audit nsswitch.conf", "sources, ordering, sudoers"),
    ("4",  C.CYAN,    "Audit krb5.conf",     "enctypes, rdns, lifetimes, PKINIT"),
    ("5",  C.CYAN,    "Audit realmd.conf",   "join secrets, automatic join"),
    ("6",  C.CYAN,    "Custom File Set",     "pick each file manually"),
    ("7",  C.MAGENTA, "Last Report",         "re-display / export"),
    ("8",  C.MAGENTA, "Hardened Templates",  "secure sssd / nss / krb5 / realmd"),
    ("9",  C.MAGENTA, "Rule Catalogue",      "list & explain rules"),
    ("10", C.BLUE,    "Self-Test Demo",      "weak + hardened fixtures"),
    ("C",  C.CYAN,    "Compare Reports",     "what is new, what was resolved"),
    ("S",  C.YELLOW,  "Settings",            "thresholds, min severity ..."),
    ("A",  C.YELLOW,  "About",               "version & scoring model"),
    ("X",  C.RED,     "Exit",                ""),
]

_DISPATCH = {
    "1":  module_scan_root,
    "2":  module_sssd,
    "3":  module_nsswitch,
    "4":  module_krb5,
    "5":  module_realmd,
    "6":  module_custom,
    "7":  module_last,
    "8":  module_templates,
    "9":  module_rules,
    "10": module_demo,
    "C":  module_compare,
    "S":  module_settings,
    "A":  module_about,
}

def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if _NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                print()
                sys.exit(0)
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)
