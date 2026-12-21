

from __future__ import annotations
from .deps import List, Optional, Path, Tuple, stat
from .context import Audit

# ═══════════════════════════════════════════════════════════════
# FILE PERMISSIONS
# ═══════════════════════════════════════════════════════════════

def _mode_info(p: Path) -> Optional[Tuple[int, int, int]]:
    try:
        st = p.stat()
    except OSError:
        return None
    return stat.S_IMODE(st.st_mode), st.st_uid, st.st_gid

def audit_perms(a: Audit, sssd_files: List[str], krb_files: List[str],
                realmd_files: List[str], keytab: Optional[Path],
                cache_dir: Optional[Path]) -> None:
    for fp in sssd_files:
        mi = _mode_info(Path(fp))
        if mi and (mi[0] & 0o077 or mi[1] != 0):
            a.add("FPM-001", fp, 0, "", f"mode {mi[0]:04o} uid {mi[1]}",
                  severity="high" if mi[0] & 0o044 else "medium")
    for fp in krb_files + realmd_files:
        mi = _mode_info(Path(fp))
        if mi and (mi[0] & 0o022):
            a.add("FPM-004", fp, 0, "", f"mode {mi[0]:04o} uid {mi[1]}")
        if fp in realmd_files and mi and mi[0] & 0o044 and \
                any(x["rule"] == "RLM-001" and x["file"] == fp for x in a.findings):
            a.add("FPM-004", fp, 0, "", f"mode {mi[0]:04o} with secrets present",
                  detail="realmd.conf containing a password is group/world readable.", severity="high")
    if keytab is not None:
        mi = _mode_info(keytab)
        if mi and (mi[0] & 0o077):
            a.add("FPM-002", str(keytab), 0, "", f"mode {mi[0]:04o} uid {mi[1]}")
    if cache_dir is not None and cache_dir.is_dir():
        mi = _mode_info(cache_dir)
        if mi and (mi[0] & 0o007):
            a.add("FPM-003", str(cache_dir), 0, "", f"directory mode {mi[0]:04o}")
        try:
            for ldb in sorted(cache_dir.glob("*.ldb"))[:50]:
                m2 = _mode_info(ldb)
                if m2 and (m2[0] & 0o077):
                    a.add("FPM-003", str(ldb), 0, "", f"mode {m2[0]:04o}")
        except OSError:
            pass
