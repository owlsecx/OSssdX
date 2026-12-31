

from __future__ import annotations
from .deps import Any, Dict, List, Optional, Path
from .parsers import IniDoc, KrbDoc, NssDoc
from .rules import make_finding

# ═══════════════════════════════════════════════════════════════
# AUDIT CONTEXT
# ═══════════════════════════════════════════════════════════════

class Audit:
    def __init__(self) -> None:
        self.findings: List[Dict[str, Any]] = []
        self.targets: List[Dict[str, str]] = []
        self.notes: List[str] = []
        self.sssd: Optional[IniDoc] = None
        self.nss: Optional[NssDoc] = None
        self.krb: Optional[KrbDoc] = None
        self.realmd: Optional[IniDoc] = None
        self._seen: set = set()

    def add(self, rid: str, file: str = "", line: int = 0, section: str = "",
            evidence: str = "", detail: str = "", severity: str = "") -> None:
        key = (rid, file, line, section, evidence)
        if key in self._seen:
            return
        self._seen.add(key)
        self.findings.append(make_finding(rid, file, line, section, evidence, detail, severity))

def _read_text(path: Path) -> Optional[str]:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
