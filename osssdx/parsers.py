

from __future__ import annotations
from .deps import Dict, List, Optional, Tuple, re

# ═══════════════════════════════════════════════════════════════
# PARSERS
# ═══════════════════════════════════════════════════════════════

class IniDoc:
    """Ordered INI parser preserving line numbers and source files (sssd / realmd)."""

    def __init__(self) -> None:
        # section -> key -> (value, file, line)
        self.sections: Dict[str, Dict[str, Tuple[str, str, int]]] = {}
        self.section_src: Dict[str, Tuple[str, int]] = {}
        self.files: List[str] = []
        self.errors: List[str] = []
        self.duplicates: List[Tuple[str, str, str, int]] = []

    def feed(self, text: str, fname: str) -> None:
        self.files.append(fname)
        cur: Optional[str] = None
        for n, raw in enumerate(text.splitlines(), 1):
            ln = raw.strip()
            if not ln or ln[0] in "#;":
                continue
            if ln.startswith("[") and ln.endswith("]"):
                cur = ln[1:-1].strip()
                key = cur.lower() if not cur.lower().startswith(("domain/", "certmap/")) else cur
                if key.lower().startswith("domain/"):
                    key = "domain/" + cur.split("/", 1)[1].strip()
                elif key.lower().startswith("certmap/"):
                    key = "certmap/" + cur.split("/", 1)[1].strip()
                cur = key
                self.sections.setdefault(cur, {})
                self.section_src.setdefault(cur, (fname, n))
                continue
            if "=" not in ln:
                self.errors.append(f"{fname}:{n}: unparsable line")
                continue
            if cur is None:
                self.errors.append(f"{fname}:{n}: option outside any section")
                continue
            k, v = ln.split("=", 1)
            k = k.strip().lower()
            v = v.strip()
            if k in self.sections[cur]:
                self.duplicates.append((cur, k, fname, n))
            self.sections[cur][k] = (v, fname, n)

    def has(self, sec: str) -> bool:
        return sec in self.sections

    def get(self, sec: str, key: str, default: Optional[str] = None) -> Optional[str]:
        e = self.sections.get(sec, {}).get(key.lower())
        return e[0] if e else default

    def where(self, sec: str, key: str) -> Tuple[str, int]:
        e = self.sections.get(sec, {}).get(key.lower())
        if e:
            return e[1], e[2]
        return self.section_src.get(sec, (self.files[0] if self.files else "", 0))

    def domain_sections(self) -> List[str]:
        return [s for s in self.sections if s.startswith("domain/")]

    def certmap_sections(self) -> List[str]:
        return [s for s in self.sections if s.startswith("certmap/")]

def parse_bool(v: Optional[str]) -> Optional[bool]:
    if v is None:
        return None
    s = v.strip().lower()
    if s in ("true", "yes", "1", "on"):
        return True
    if s in ("false", "no", "0", "off"):
        return False
    return None

def parse_int(v: Optional[str]) -> Optional[int]:
    if v is None:
        return None
    s = v.strip().lower()
    try:
        if s.startswith("0x"):
            return int(s, 16)
        return int(s)
    except ValueError:
        return None

def split_list(v: Optional[str]) -> List[str]:
    if not v:
        return []
    return [x.strip() for x in v.split(",") if x.strip()]

def parse_krb_duration(v: Optional[str]) -> Optional[int]:
    """Parse krb5 durations ('10h', '7d', '1d 2h', '36000', '10:00:00') to seconds."""
    if v is None:
        return None
    s = v.strip().lower()
    if not s:
        return None
    if re.fullmatch(r"\d+", s):
        return int(s)
    m = re.fullmatch(r"(\d+):(\d+)(?::(\d+))?", s)
    if m:
        return int(m.group(1)) * 3600 + int(m.group(2)) * 60 + int(m.group(3) or 0)
    total = 0
    found = False
    for num, unit in re.findall(r"(\d+)\s*([dhms])", s):
        found = True
        total += int(num) * {"d": 86400, "h": 3600, "m": 60, "s": 1}[unit]
    return total if found else None

class KrbDoc:
    """krb5.conf parser (sections, nested { } relations, includes not followed)."""

    def __init__(self) -> None:
        # list of (section, path, key, value, file, line)
        self.entries: List[Tuple[str, str, str, str, str, int]] = []
        self.files: List[str] = []
        self.includes: List[str] = []

    def feed(self, text: str, fname: str) -> None:
        self.files.append(fname)
        sec = ""
        stack: List[str] = []
        for n, raw in enumerate(text.splitlines(), 1):
            ln = raw.strip()
            if not ln or ln[0] in "#;":
                continue
            if ln.startswith(("include ", "includedir ", "module ")):
                self.includes.append(ln)
                continue
            m = re.fullmatch(r"\[([^\]]+)\]\s*\*?", ln)
            if m:
                sec = m.group(1).strip().lower()
                stack = []
                continue
            if ln == "}":
                if stack:
                    stack.pop()
                continue
            if "=" in ln:
                k, v = ln.split("=", 1)
                k = k.strip()
                v = v.strip()
                if v == "{":
                    stack.append(k)
                    continue
                if v.endswith("*"):
                    v = v[:-1].strip()
                self.entries.append((sec, "/".join(stack), k.lower(), v, fname, n))

    def get(self, sec: str, key: str) -> Optional[Tuple[str, str, int]]:
        last = None
        for s, p, k, v, f, n in self.entries:
            if s == sec and k == key and not p:
                last = (v, f, n)
        return last

    def find(self, key: str) -> List[Tuple[str, str, str, str, int]]:
        return [(s, p, v, f, n) for s, p, k, v, f, n in self.entries if k == key]

class NssDoc:
    def __init__(self) -> None:
        self.dbs: Dict[str, Tuple[List[str], str, int, str]] = {}
        self.file = ""

    def feed(self, text: str, fname: str) -> None:
        self.file = fname
        for n, raw in enumerate(text.splitlines(), 1):
            ln = raw.split("#", 1)[0].strip()
            if not ln or ":" not in ln:
                continue
            db, rest = ln.split(":", 1)
            toks = [t for t in re.split(r"\s+", rest.strip()) if t]
            srcs = [t.lower() for t in toks if not t.startswith("[")]
            self.dbs[db.strip().lower()] = (srcs, fname, n, ln)

    def sources(self, db: str) -> List[str]:
        e = self.dbs.get(db)
        return e[0] if e else []
