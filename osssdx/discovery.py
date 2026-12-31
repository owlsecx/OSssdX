

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path
from .config import CONFIG
from .context import Audit, _read_text
from .krb5 import audit_krb5
from .nsswitch import audit_nsswitch
from .parsers import IniDoc, KrbDoc, NssDoc
from .permissions import audit_perms
from .realmd import audit_realmd
from .scoring import build_report
from .sssd import audit_sssd

# ═══════════════════════════════════════════════════════════════
# DISCOVERY & ORCHESTRATION
# ═══════════════════════════════════════════════════════════════

def discover_root(root: str) -> Dict[str, Any]:
    """Locate identity-client configuration beneath an (offline) root filesystem."""
    r = Path(root).expanduser()
    found: Dict[str, Any] = {"sssd": [], "nsswitch": None, "krb5": [], "realmd": None,
                             "keytab": None, "cache_dir": None}
    main = r / "etc/sssd/sssd.conf"
    if main.is_file():
        found["sssd"].append(str(main))
    cd = r / "etc/sssd/conf.d"
    if cd.is_dir():
        try:
            for p in sorted(cd.glob("*.conf")):
                if p.is_file() and not p.name.startswith("."):
                    found["sssd"].append(str(p))
        except OSError:
            pass
    ns = r / "etc/nsswitch.conf"
    if ns.is_file():
        found["nsswitch"] = str(ns)
    else:
        alt = r / "usr/etc/nsswitch.conf"
        if alt.is_file():
            found["nsswitch"] = str(alt)
    kc = r / "etc/krb5.conf"
    if kc.is_file():
        found["krb5"].append(str(kc))
    kd = r / "etc/krb5.conf.d"
    if kd.is_dir():
        try:
            for p in sorted(kd.iterdir()):
                if p.is_file() and not p.name.startswith(".") and not p.name.endswith(("~", ".rpmnew", ".rpmsave")):
                    found["krb5"].append(str(p))
        except OSError:
            pass
    rc = r / "etc/realmd.conf"
    if rc.is_file():
        found["realmd"] = str(rc)
    kt = r / "etc/krb5.keytab"
    if kt.exists():
        found["keytab"] = str(kt)
    for cdir in ("var/lib/sss/db",):
        p = r / cdir
        if p.is_dir():
            found["cache_dir"] = str(p)
    return found

def run_audit(sssd: Optional[List[str]] = None, nsswitch: Optional[str] = None,
              krb5: Optional[List[str]] = None, realmd: Optional[str] = None,
              keytab: Optional[str] = None, cache_dir: Optional[str] = None,
              check_perms: Optional[bool] = None, root: str = "") -> Dict[str, Any]:
    a = Audit()
    sssd = [x for x in (sssd or []) if x]
    krb5 = [x for x in (krb5 or []) if x]
    if check_perms is None:
        check_perms = bool(CONFIG.get("check_perms", True))
    if sssd:
        d = IniDoc()
        for fp in sssd:
            t = _read_text(Path(fp))
            if t is None:
                a.notes.append(f"cannot read {fp}")
                continue
            d.feed(t, fp)
            a.targets.append({"kind": "sssd", "path": fp})
        if d.files:
            a.sssd = d
            audit_sssd(a, d)
    if nsswitch:
        t = _read_text(Path(nsswitch))
        if t is None:
            a.notes.append(f"cannot read {nsswitch}")
        else:
            ns = NssDoc()
            ns.feed(t, nsswitch)
            a.nss = ns
            a.targets.append({"kind": "nsswitch", "path": nsswitch})
            audit_nsswitch(a, ns, a.sssd)
    if krb5:
        k = KrbDoc()
        for fp in krb5:
            t = _read_text(Path(fp))
            if t is None:
                a.notes.append(f"cannot read {fp}")
                continue
            k.feed(t, fp)
            a.targets.append({"kind": "krb5", "path": fp})
        if k.files:
            a.krb = k
            referenced = True
            if a.sssd is not None:
                referenced = any(
                    (a.sssd.get(s, "auth_provider") or a.sssd.get(s, "id_provider") or "").lower()
                    in ("krb5", "ad", "ipa") for s in a.sssd.domain_sections())
            audit_krb5(a, k, referenced)
    if realmd:
        t = _read_text(Path(realmd))
        if t is None:
            a.notes.append(f"cannot read {realmd}")
        else:
            rd = IniDoc()
            rd.feed(t, realmd)
            a.realmd = rd
            a.targets.append({"kind": "realmd", "path": realmd})
            audit_realmd(a, rd)
    if check_perms:
        audit_perms(a, sssd, krb5, [realmd] if realmd else [],
                    Path(keytab) if keytab else None,
                    Path(cache_dir) if cache_dir else None)
    return build_report(a, root)

def run_root(root: str, check_perms: Optional[bool] = None) -> Dict[str, Any]:
    f = discover_root(root)
    rep = run_audit(f["sssd"], f["nsswitch"], f["krb5"], f["realmd"],
                    f["keytab"], f["cache_dir"], check_perms, root)
    if not rep["targets"]:
        rep["notes"].append(f"No SSSD / nsswitch / krb5 / realmd configuration found under {root}")
    return rep
