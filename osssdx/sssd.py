

from __future__ import annotations
from .deps import List, Tuple, re
from .config import CONFIG
from .context import Audit
from .masking import evidence_kv, is_secret_key
from .parsers import IniDoc, parse_bool, parse_int, split_list
from .rules import RULES

# ═══════════════════════════════════════════════════════════════
# SSSD ANALYSIS
# ═══════════════════════════════════════════════════════════════

_TMPISH = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")
_WEAK_CIPHER_RE = re.compile(r"(?<![!-])\b(NULL|EXPORT|RC4|DES|3DES|MD5|aNULL|eNULL|ADH|LOW)\b", re.I)
_LOGIN_SHELLS = ("/bin/bash", "/usr/bin/bash", "/bin/sh", "/usr/bin/zsh", "/bin/zsh")

def _tmpish(path: str) -> bool:
    p = path.strip().rstrip("/")
    return any(p == t or p.startswith(t + "/") for t in _TMPISH)

def audit_sssd_core(a: Audit, d: IniDoc) -> None:
    f0 = d.files[0] if d.files else "sssd.conf"
    if not d.has("sssd"):
        a.add("SSG-002", f0, 0, "sssd", "[sssd] section missing",
              detail="No [sssd] section found — SSSD cannot start with this configuration.")
        doms: List[str] = []
    else:
        cfv = d.get("sssd", "config_file_version")
        f, n = d.where("sssd", "config_file_version")
        if cfv is None or cfv.strip() != "2":
            a.add("SSG-001", f, n, "sssd",
                  "config_file_version missing" if cfv is None else evidence_kv("config_file_version", cfv))
        doms = split_list(d.get("sssd", "domains"))
        f, n = d.where("sssd", "domains")
        if not doms:
            a.add("SSG-002", f, n, "sssd", evidence_kv("domains", d.get("sssd", "domains") or ""))
        for dn in doms:
            if not d.has("domain/" + dn):
                a.add("SSG-006", f, n, "sssd", f"domains contains '{dn}'",
                      detail=f"No [domain/{dn}] section exists in the parsed files.")
        efd = parse_bool(d.get("sssd", "enable_files_domain"))
        if efd and doms:
            f, n = d.where("sssd", "enable_files_domain")
            a.add("SSG-003", f, n, "sssd", "enable_files_domain = true")
        svcs = [s.lower() for s in split_list(d.get("sssd", "services"))]
        f, n = d.where("sssd", "services")
        if d.get("sssd", "services") is not None:
            missing = [s for s in ("nss", "pam") if s not in svcs]
            if missing:
                a.add("SSG-004", f, n, "sssd", evidence_kv("services", d.get("sssd", "services") or ""),
                      detail="Responders missing: " + ", ".join(missing) +
                             " (fine only if socket-activated via systemd).")
        explicit_sudo = any((d.get(s, "sudo_provider") or "").lower() not in ("", "none")
                            for s in d.domain_sections())
        if explicit_sudo and d.get("sssd", "services") is not None and "sudo" not in svcs:
            a.add("SSG-011", f, n, "sssd", evidence_kv("services", d.get("sssd", "services") or ""))
        wants_ssh = any(d.get(s, "ldap_user_ssh_public_key") for s in d.domain_sections())
        wants_cert = parse_bool(d.get("pam", "pam_cert_auth"))
        if d.get("sssd", "services") is not None:
            if wants_ssh and "ssh" not in svcs:
                a.add("SSG-012", f, n, "sssd", "ldap_user_ssh_public_key set; 'ssh' not in services")
            if wants_cert and "pam" not in svcs:
                a.add("SSG-012", f, n, "sssd", "pam_cert_auth = True; 'pam' not in services")
        user = d.get("sssd", "user")
        if user is None or user.strip() == "root":
            a.add("SSG-014", f0, d.section_src.get("sssd", (f0, 0))[1], "sssd",
                  "user = root" if user else "user not set (root)")
        cv = d.get("sssd", "certificate_verification") or d.get("pam", "certificate_verification")
        if cv:
            sec = "sssd" if d.get("sssd", "certificate_verification") else "pam"
            low = cv.lower()
            f, n = d.where(sec, "certificate_verification")
            if "no_verification" in low:
                a.add("SSG-010", f, n, sec, evidence_kv("certificate_verification", cv))
            elif "no_ocsp" in low and "crl_file" not in low:
                a.add("SSG-010", f, n, sec, evidence_kv("certificate_verification", cv),
                      detail="OCSP disabled and no crl_file configured — revocation is never checked.",
                      severity="medium")
    # debug levels anywhere
    for sec, kv in d.sections.items():
        if "debug_level" in kv:
            v, f, n = kv["debug_level"]
            lvl = parse_int(v)
            if lvl is not None and (6 <= lvl <= 10 or lvl >= 0x0400):
                a.add("SSG-005", f, n, sec, evidence_kv("debug_level", v))
    # [pam]
    if d.has("pam"):
        oce = parse_int(d.get("pam", "offline_credentials_expiration"))
        if oce == 0 and any(parse_bool(d.get(s, "cache_credentials")) for s in d.domain_sections()):
            f, n = d.where("pam", "offline_credentials_expiration")
            a.add("SSG-007", f, n, "pam", "offline_credentials_expiration = 0")
        ofa = d.get("pam", "offline_failed_login_attempts")
        if ofa is not None and parse_int(ofa) == 0 and \
                any(parse_bool(d.get(s, "cache_credentials")) for s in d.domain_sections()):
            f, n = d.where("pam", "offline_failed_login_attempts")
            a.add("SSG-008", f, n, "pam", "offline_failed_login_attempts = 0")
    elif any(parse_bool(d.get(s, "cache_credentials")) for s in d.domain_sections()):
        a.add("SSG-007", f0, 0, "pam", "[pam] section absent (offline_credentials_expiration defaults to 0)")
    # [nss]
    fu = [x.lower() for x in split_list(d.get("nss", "filter_users"))]
    if d.domain_sections() and "root" not in fu:
        f, n = d.where("nss", "filter_users") if d.has("nss") else (f0, 0)
        a.add("SSG-009", f, n, "nss",
              evidence_kv("filter_users", d.get("nss", "filter_users") or "") if d.get("nss", "filter_users")
              else "filter_users not set")
    mct = parse_int(d.get("nss", "memcache_timeout"))
    if mct is not None and mct > 3600:
        f, n = d.where("nss", "memcache_timeout")
        a.add("SSG-013", f, n, "nss", evidence_kv("memcache_timeout", str(mct)))
    if d.duplicates:
        for sec, k, f, n in d.duplicates[:20]:
            a.notes.append(f"{f}:{n}: duplicate option '{k}' in [{sec}] (last value wins)")
    for e in d.errors[:20]:
        a.notes.append(e)

def _uris(d: IniDoc, sec: str) -> List[Tuple[str, str]]:
    out: List[Tuple[str, str]] = []
    for k in ("ldap_uri", "ldap_backup_uri", "ldap_chpass_uri", "ldap_chpass_backup_uri"):
        for u in split_list(d.get(sec, k)):
            out.append((k, u))
    return out

def audit_sssd_domain(a: Audit, d: IniDoc, sec: str, n_domains: int) -> None:
    g = lambda k: d.get(sec, k)                       # noqa: E731
    w = lambda k: d.where(sec, k)                     # noqa: E731
    idp = (g("id_provider") or "").lower()
    authp = (g("auth_provider") or idp).lower()
    accp = g("access_provider")
    ldap_like = idp in ("ldap", "ad", "ipa") or authp in ("ldap", "ad", "ipa") or \
        (g("ldap_uri") is not None)
    f0, n0 = d.section_src.get(sec, ("", 0))

    # ---- transport ----
    start_tls = parse_bool(g("ldap_id_use_start_tls"))
    reqcert = (g("ldap_tls_reqcert") or "").lower()
    uses_tls = False
    if ldap_like and idp not in ("ad", "ipa"):
        for k, u in _uris(d, sec):
            lu = u.lower()
            f, n = w(k)
            if lu.startswith("ldaps://"):
                uses_tls = True
            elif lu.startswith("ldap://"):
                if start_tls is not True:
                    a.add("SSD-001", f, n, sec, f"{k} = {u}",
                          detail=RULES["SSD-001"]["description"] +
                          (" ldap_id_use_start_tls is not enabled." if start_tls is None
                           else " ldap_id_use_start_tls = false."))
                else:
                    uses_tls = True
        if start_tls:
            uses_tls = True
    if idp in ("ad", "ipa"):
        uses_tls = uses_tls or any(u.lower().startswith("ldaps://") for _, u in _uris(d, sec))
    if start_tls is False:
        f, n = w("ldap_id_use_start_tls")
        a.add("SSD-006", f, n, sec, "ldap_id_use_start_tls = false")
    if reqcert in ("never", "allow"):
        f, n = w("ldap_tls_reqcert")
        a.add("SSD-002", f, n, sec, evidence_kv("ldap_tls_reqcert", reqcert))
    elif reqcert == "try":
        f, n = w("ldap_tls_reqcert")
        a.add("SSD-003", f, n, sec, "ldap_tls_reqcert = try")
    if parse_bool(g("ldap_auth_disable_tls_never_use_in_production")):
        f, n = w("ldap_auth_disable_tls_never_use_in_production")
        a.add("SSD-007", f, n, sec, "ldap_auth_disable_tls_never_use_in_production = true")
    if idp == "ad" and parse_bool(g("ad_use_ldaps")) is False:
        f, n = w("ad_use_ldaps")
        a.add("SSD-008", f, n, sec, "ad_use_ldaps = false")
    if uses_tls and idp not in ("ad", "ipa") and not g("ldap_tls_cacert") and not g("ldap_tls_cacertdir") \
            and reqcert not in ("never", "allow"):
        a.add("SSD-009", f0, n0, sec, "no ldap_tls_cacert / ldap_tls_cacertdir")
    cs = g("ldap_tls_cipher_suite")
    if cs:
        weak = [m for m in _WEAK_CIPHER_RE.findall(cs)]
        if weak:
            f, n = w("ldap_tls_cipher_suite")
            a.add("SSD-010", f, n, sec, evidence_kv("ldap_tls_cipher_suite", cs),
                  detail="Weak tokens enabled: " + ", ".join(sorted(set(x.upper() for x in weak))))
    ssf = parse_int(g("ldap_sasl_minssf"))
    if ssf is not None and ssf < 56 and g("ldap_sasl_mech"):
        f, n = w("ldap_sasl_minssf")
        a.add("SSD-011", f, n, sec, f"ldap_sasl_minssf = {ssf}")

    # ---- secrets ----
    tok = g("ldap_default_authtok")
    toktype = (g("ldap_default_authtok_type") or "password").lower()
    if tok is not None and tok.strip():
        f, n = w("ldap_default_authtok")
        if toktype == "obfuscated_password":
            a.add("SSD-005", f, n, sec, evidence_kv("ldap_default_authtok", tok))
        else:
            a.add("SSD-004", f, n, sec, evidence_kv("ldap_default_authtok", tok),
                  detail=RULES["SSD-004"]["description"] +
                  (f" Bind DN: {g('ldap_default_bind_dn')}." if g("ldap_default_bind_dn") else ""))
    for k, (v, f, n) in d.sections.get(sec, {}).items():
        if k in ("ldap_default_authtok",):
            continue
        if is_secret_key(k) and v.strip() and k.endswith(("password", "authtok", "secret")):
            a.add("SSD-004", f, n, sec, evidence_kv(k, v),
                  detail=f"Secret-looking option '{k}' stored in configuration.")

    # ---- caching ----
    cc = parse_bool(g("cache_credentials"))
    if cc:
        f, n = w("cache_credentials")
        if parse_bool(g("krb5_store_password_if_offline")):
            f2, n2 = w("krb5_store_password_if_offline")
            a.add("SSD-020", f2, n2, sec,
                  "cache_credentials = true + krb5_store_password_if_offline = true")
        else:
            a.add("SSD-021", f, n, sec, "cache_credentials = true")
    ect = parse_int(g("entry_cache_timeout"))
    mx = int(CONFIG.get("max_entry_cache_s", 86400))
    if ect is not None and ect > mx:
        f, n = w("entry_cache_timeout")
        a.add("SSD-022", f, n, sec, f"entry_cache_timeout = {ect}",
              detail=RULES["SSD-022"]["description"] + f" ({ect // 3600}h > {mx // 3600}h threshold).")
        if parse_int(g("refresh_expired_interval")) in (None, 0):
            a.add("SSD-023", f, n, sec, "refresh_expired_interval not set / 0")
    for k in ("entry_cache_user_timeout", "entry_cache_group_timeout", "entry_cache_sudo_timeout"):
        v = parse_int(g(k))
        if v is not None and v > mx:
            f, n = w(k)
            a.add("SSD-022", f, n, sec, f"{k} = {v}")

    # ---- exposure ----
    if parse_bool(g("enumerate")):
        f, n = w("enumerate")
        a.add("SSD-030", f, n, sec, "enumerate = true")
    if parse_bool(g("ignore_group_members")):
        f, n = w("ignore_group_members")
        a.add("SSD-031", f, n, sec, "ignore_group_members = true")
    est = parse_int(g("ldap_enumeration_search_timeout"))
    if est is not None and est > int(CONFIG.get("max_enum_timeout_s", 60)):
        f, n = w("ldap_enumeration_search_timeout")
        a.add("SSD-032", f, n, sec, f"ldap_enumeration_search_timeout = {est}")
    if parse_bool(g("ldap_referrals")):
        f, n = w("ldap_referrals")
        a.add("SSD-033", f, n, sec, "ldap_referrals = true")
    if n_domains > 1 and parse_bool(g("use_fully_qualified_names")) is not True:
        f, n = w("use_fully_qualified_names") if g("use_fully_qualified_names") else (f0, n0)
        a.add("SSD-034", f, n, sec, f"use_fully_qualified_names = {g('use_fully_qualified_names') or 'false (default)'}")

    # ---- access ----
    acc = (accp or "").lower()
    if acc == "permit":
        f, n = w("access_provider")
        a.add("SSD-040", f, n, sec, "access_provider = permit")
    elif accp is None and idp in ("ldap", "proxy", "krb5", "files", "local", ""):
        if idp:
            a.add("SSD-041", f0, n0, sec, f"id_provider = {idp}; access_provider not set")
    elif acc == "simple":
        au = split_list(g("simple_allow_users"))
        ag = split_list(g("simple_allow_groups"))
        if not au and not ag:
            f, n = w("access_provider")
            a.add("SSD-042", f, n, sec, "access_provider = simple; simple_allow_users/groups empty",
                  detail=RULES["SSD-042"]["description"] +
                  (" Only deny lists are set." if (g("simple_deny_users") or g("simple_deny_groups")) else ""))
    elif acc == "ldap":
        order = [x.lower() for x in split_list(g("ldap_access_order") or "filter")]
        if "filter" in order and not (g("ldap_access_filter") or "").strip():
            f, n = w("access_provider")
            a.add("SSD-043", f, n, sec, "access_provider = ldap; ldap_access_filter empty")
    if idp == "ad" or acc == "ad":
        gpo = (g("ad_gpo_access_control") or "").lower()
        if gpo in ("disabled", "permissive"):
            f, n = w("ad_gpo_access_control")
            a.add("SSD-044", f, n, sec, f"ad_gpo_access_control = {gpo}")
    mi = parse_int(g("min_id"))
    if mi is not None and mi < 1000:
        f, n = w("min_id")
        a.add("SSD-045", f, n, sec, f"min_id = {mi}",
              severity="high" if mi == 0 else "")
    if authp in ("none", "proxy"):
        f, n = w("auth_provider") if g("auth_provider") else w("id_provider")
        a.add("SSD-046", f, n, sec, f"auth_provider = {authp}")
    if idp in ("proxy", "files", "local"):
        f, n = w("id_provider")
        a.add("SSD-047", f, n, sec, f"id_provider = {idp}")
    sp = (g("sudo_provider") or "").lower()
    if sp and sp != "none":
        mxs = int(CONFIG.get("max_sudo_refresh_s", 21600))
        for k, lim in (("ldap_sudo_full_refresh_interval", mxs), ("ldap_sudo_smart_refresh_interval", 3600)):
            v = parse_int(g(k))
            if v is not None and v > lim:
                f, n = w(k)
                a.add("SSD-048", f, n, sec, f"{k} = {v}")
        est2 = parse_int(g("entry_cache_sudo_timeout"))
        if est2 is not None and est2 > mxs:
            f, n = w("entry_cache_sudo_timeout")
            a.add("SSD-048", f, n, sec, f"entry_cache_sudo_timeout = {est2}")
    if parse_bool(g("dyndns_update")):
        auth = (g("dyndns_auth") or "gss-tsig").lower()
        if auth == "none" or idp not in ("ad", "ipa") and g("dyndns_auth") is None:
            f, n = w("dyndns_auth") if g("dyndns_auth") else w("dyndns_update")
            a.add("SSD-049", f, n, sec, f"dyndns_update = true; dyndns_auth = {g('dyndns_auth') or '(default)'}",
                  detail=RULES["SSD-049"]["description"] +
                  ("" if auth == "none" else " Non-AD/IPA provider: GSS-TSIG credentials likely unavailable."))
    if authp in ("krb5", "ad", "ipa") or g("krb5_server") or g("krb5_realm"):
        kv = parse_bool(g("krb5_validate"))
        if kv is False:
            f, n = w("krb5_validate")
            a.add("SSD-050", f, n, sec, "krb5_validate = false")
        fast = (g("krb5_use_fast") or "").lower()
        if fast == "never":
            f, n = w("krb5_use_fast")
            a.add("SSD-051", f, n, sec, "krb5_use_fast = never")
    if (g("ldap_pwd_policy") or "").lower() == "none" and authp == "ldap":
        f, n = w("ldap_pwd_policy")
        a.add("SSD-052", f, n, sec, "ldap_pwd_policy = none")

    # ---- homedir / shell ----
    for k in ("fallback_homedir", "override_homedir", "homedir_substring"):
        v = g(k)
        if v and _tmpish(v):
            f, n = w(k)
            a.add("SSD-060", f, n, sec, evidence_kv(k, v))
    oh = g("override_homedir")
    if oh and not re.search(r"%[udfUlPhH]", oh) and not _tmpish(oh):
        f, n = w("override_homedir")
        a.add("SSD-061", f, n, sec, evidence_kv("override_homedir", oh))
    for k in ("override_shell", "default_shell"):
        v = g(k)
        if v and v.strip() in _LOGIN_SHELLS:
            f, n = w(k)
            a.add("SSD-062", f, n, sec, evidence_kv(k, v))

def audit_sssd_global_shells(a: Audit, d: IniDoc) -> None:
    for k in ("override_shell", "default_shell"):
        v = d.get("nss", k)
        if v and v.strip() in _LOGIN_SHELLS:
            f, n = d.where("nss", k)
            a.add("SSD-062", f, n, "nss", evidence_kv(k, v))
    for k in ("fallback_homedir", "override_homedir"):
        v = d.get("nss", k)
        if v and _tmpish(v):
            f, n = d.where("nss", k)
            a.add("SSD-060", f, n, "nss", evidence_kv(k, v))
        if k == "override_homedir" and v and not re.search(r"%[udfUlPhH]", v) and not _tmpish(v):
            f, n = d.where("nss", k)
            a.add("SSD-061", f, n, "nss", evidence_kv(k, v))

def audit_certmap(a: Audit, d: IniDoc) -> None:
    for sec in d.certmap_sections():
        mr = d.get(sec, "matchrule")
        mp = d.get(sec, "maprule")
        f, n = d.section_src.get(sec, ("", 0))
        if not mr or not mr.strip():
            a.add("SSD-070", f, n, sec, f"[{sec}] has no matchrule")
            continue
        fm, nm = d.where(sec, "matchrule")
        toks = re.findall(r"<([A-Z_]+)>", mr)
        if toks and set(toks) <= {"ISSUER"}:
            a.add("SSD-071", fm, nm, sec, evidence_kv("matchrule", mr),
                  detail="matchrule only pins the issuer; any certificate from that CA (any EKU) matches.")
        elif re.search(r"<SUBJECT>\s*\.\*|<SUBJECT>\s*\^?\s*\.\+", mr):
            a.add("SSD-071", fm, nm, sec, evidence_kv("matchrule", mr),
                  detail="Subject wildcard in matchrule.")
        if mp and re.search(r"\(\s*cn\s*=\s*\{subject_dn[^}]*\}", mp, re.I):
            fp, np_ = d.where(sec, "maprule")
            a.add("SSD-071", fp, np_, sec, evidence_kv("maprule", mp),
                  detail="maprule maps by CN/subject text rather than an exact binary certificate or altSecurityIdentities.")

def audit_sssd(a: Audit, d: IniDoc) -> None:
    audit_sssd_core(a, d)
    doms = d.domain_sections()
    for sec in doms:
        audit_sssd_domain(a, d, sec, len(doms))
    audit_sssd_global_shells(a, d)
    audit_certmap(a, d)
