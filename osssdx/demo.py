

from __future__ import annotations
from .deps import List, Path, io, json, os, shutil, sys, tempfile
from .discovery import run_root
from .export import EXPORTERS, report_to_json, report_to_sarif
from .finding_model import sev_at_least, sev_label
from .render import render_report, top_actions
from .templates import TPL_NSSWITCH, TPL_REALMD, tpl_krb5, tpl_sssd_ldap
from .ui import C, color, err, hint, info, ok, print_header, section

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS = ("S3cr3t-Bind-Pw!2026", "OTP-9f8e7d6c5b", "Zm9vYmFyLW9iZnVzY2F0ZWQ=",
                 "JoinAdm1n#Pass")

DEMO_WEAK_SSSD = """[sssd]
services = nss
domains = corp.example.com, legacy.example.com, ghost.example.com
enable_files_domain = true
debug_level = 9
certificate_verification = no_verification

[nss]
memcache_timeout = 86400
override_homedir = /srv/shared
default_shell = /bin/bash

[pam]
offline_credentials_expiration = 0
offline_failed_login_attempts = 0
pam_cert_auth = True

[domain/corp.example.com]
id_provider = ldap
auth_provider = ldap
access_provider = permit
sudo_provider = ldap
ldap_uri = ldap://ldap.corp.example.com
ldap_backup_uri = ldaps://ldap2.corp.example.com
ldap_id_use_start_tls = false
ldap_tls_reqcert = never
ldap_tls_cipher_suite = ALL:NULL:RC4:3DES
ldap_auth_disable_tls_never_use_in_production = true
ldap_default_bind_dn = cn=sssd,ou=svc,dc=corp,dc=example,dc=com
ldap_default_authtok = S3cr3t-Bind-Pw!2026
ldap_referrals = true
ldap_pwd_policy = none
ldap_user_ssh_public_key = sshPublicKey
ldap_sudo_full_refresh_interval = 604800
ldap_sudo_smart_refresh_interval = 86400
ldap_enumeration_search_timeout = 600
cache_credentials = true
krb5_store_password_if_offline = true
krb5_server = kdc.corp.example.com
krb5_validate = false
krb5_use_fast = never
enumerate = true
ignore_group_members = true
entry_cache_timeout = 2592000
min_id = 0
fallback_homedir = /tmp/%u
override_shell = /bin/bash
dyndns_update = true
dyndns_auth = none
debug_level = 7

[domain/legacy.example.com]
id_provider = ldap
auth_provider = proxy
ldap_uri = ldaps://legacy.example.com
ldap_tls_reqcert = allow
ldap_default_authtok_type = obfuscated_password
ldap_default_authtok = Zm9vYmFyLW9iZnVzY2F0ZWQ=
ldap_sasl_mech = GSSAPI
ldap_sasl_minssf = 0

[domain/ad.example.com]
id_provider = ad
access_provider = simple
ad_use_ldaps = false
ad_gpo_access_control = permissive
ldap_tls_reqcert = try

[certmap/corp.example.com/anycert]
maprule = (cn={subject_dn})

[certmap/corp.example.com/issuer]
matchrule = <ISSUER>^CN=Corp CA,O=Example$
"""

DEMO_WEAK_NSS = """passwd:     ldap files
group:      sss files
shadow:     ldap
hosts:      dns
automount:  ldap
netgroup:   nis
sudoers:    ldap
"""

DEMO_WEAK_KRB5 = """[libdefaults]
    allow_weak_crypto = true
    dns_lookup_realm = true
    dns_canonicalize_hostname = true
    rdns = true
    forwardable = true
    ticket_lifetime = 7d
    renew_lifetime = 90d
    clockskew = 3600
    udp_preference_limit = 1465
    verify_ap_req_nofail = false
    default_ccache_name = FILE:/tmp/krb5cc_%{uid}
    default_tkt_enctypes = arcfour-hmac-md5 des-cbc-crc aes256-cts-hmac-sha1-96
    permitted_enctypes = rc4-hmac des3-cbc-sha1 aes128-cts-hmac-sha1-96

[realms]
    CORP.EXAMPLE.COM = {
        kdc = kdc.corp.example.com
        pkinit_require_crl_checking = false
    }
"""

DEMO_WEAK_REALMD = """[service]
automatic-install = yes

[users]
default-home = /tmp/%U
default-shell = /bin/bash

[corp.example.com]
fully-qualified-names = no
manage-system = yes
one-time-password = OTP-9f8e7d6c5b
admin-password = JoinAdm1n#Pass
"""

DEMO_EXPECTED: List[str] = [
    "SSG-001", "SSG-003", "SSG-004", "SSG-005", "SSG-006", "SSG-007", "SSG-008",
    "SSG-009", "SSG-010", "SSG-011", "SSG-012", "SSG-013",
    "SSD-001", "SSD-002", "SSD-003", "SSD-004", "SSD-005", "SSD-006", "SSD-007",
    "SSD-008", "SSD-010", "SSD-011", "SSD-020", "SSD-022", "SSD-023",
    "SSD-030", "SSD-031", "SSD-032", "SSD-033", "SSD-034",
    "SSD-040", "SSD-041", "SSD-042", "SSD-044", "SSD-045", "SSD-046", "SSD-048", "SSD-049",
    "SSD-050", "SSD-051", "SSD-052", "SSD-060", "SSD-061", "SSD-062", "SSD-070", "SSD-071",
    "NSS-001", "NSS-003", "NSS-004", "NSS-005", "NSS-006", "NSS-007", "NSS-008",
    "KRB-001", "KRB-002", "KRB-003", "KRB-004", "KRB-005", "KRB-006", "KRB-007",
    "KRB-008", "KRB-009", "KRB-010", "KRB-011", "KRB-012", "KRB-013",
    "RLM-001", "RLM-002", "RLM-003", "RLM-004", "RLM-005", "RLM-006",
    "FPM-001", "FPM-002", "FPM-003", "FPM-004",
]

def _write_fixture(base: Path, rel: str, text: str, mode: int) -> Path:
    p = base / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(text, encoding="utf-8")
    os.chmod(p, mode)
    return p

def run_demo(verbose: bool = True) -> int:
    """Build weak + hardened fixture trees, audit both, verify detections. 0 ok / 3 missed."""
    print_header("OSssdX self-test (--demo)")
    tmp = Path(tempfile.mkdtemp(prefix="osssdx-demo-"))
    rc = 0
    try:
        weak = tmp / "weak"
        _write_fixture(weak, "etc/sssd/sssd.conf", DEMO_WEAK_SSSD, 0o644)
        _write_fixture(weak, "etc/nsswitch.conf", DEMO_WEAK_NSS, 0o644)
        _write_fixture(weak, "etc/krb5.conf", DEMO_WEAK_KRB5, 0o666)
        _write_fixture(weak, "etc/realmd.conf", DEMO_WEAK_REALMD, 0o644)
        _write_fixture(weak, "etc/krb5.keytab", "not-a-real-keytab\n", 0o644)
        _write_fixture(weak, "var/lib/sss/db/cache_corp.example.com.ldb", "fake\n", 0o644)
        os.chmod(weak / "var/lib/sss/db", 0o755)

        hard = tmp / "hardened"
        _write_fixture(hard, "etc/sssd/sssd.conf", tpl_sssd_ldap(), 0o600)
        _write_fixture(hard, "etc/sssd/conf.d/50-ad.conf", "", 0o600)
        _write_fixture(hard, "etc/nsswitch.conf", TPL_NSSWITCH, 0o644)
        _write_fixture(hard, "etc/krb5.conf", tpl_krb5(), 0o644)
        _write_fixture(hard, "etc/realmd.conf", TPL_REALMD, 0o644)
        _write_fixture(hard, "etc/krb5.keytab", "not-a-real-keytab\n", 0o600)
        _write_fixture(hard, "var/lib/sss/db/cache_example.com.ldb", "fake\n", 0o600)
        os.chmod(hard / "var/lib/sss/db", 0o700)

        info("Auditing weak fixture set …")
        wrep = run_root(str(weak), check_perms=True)
        is_root = (os.geteuid() == 0) if hasattr(os, "geteuid") else False
        got = {f["rule"] for f in wrep["findings"]}
        expected = list(DEMO_EXPECTED)
        if not is_root:
            # fixtures are owned by the invoking user; ownership-based checks still fire
            pass
        missed = [r for r in expected if r not in got]
        ok(f"Weak set: {len(wrep['findings'])} findings, {len(got)} distinct rules, "
           f"score {wrep['score']} grade {wrep['grade']}")
        if missed:
            err("Missed expected detections: " + ", ".join(missed))
            rc = 3
        else:
            ok(f"All {len(expected)} expected detections present.")

        info("Auditing hardened fixture set …")
        hrep = run_root(str(hard), check_perms=True)
        bad = [f for f in hrep["findings"]
               if sev_at_least(f["severity"], "medium") and not
               (f["rule"] == "FPM-001" and not is_root)]
        lows = [f for f in hrep["findings"] if f["severity"] == "low"]
        ok(f"Hardened set: {len(hrep['findings'])} findings "
           f"(medium+: {len(bad)}, low: {len(lows)}), score {hrep['score']} grade {hrep['grade']}")
        for f in hrep["findings"]:
            hint(f"{f['rule']} {f['severity']}: {f['evidence']}")
        if bad or len(lows) > 3:
            err("Hardened templates are not near-zero.")
            rc = 3
        else:
            ok("Hardened templates audit clean (near-zero).")

        info("Checking secret masking across all export formats …")
        blobs = [fn(wrep) for fn, _ in EXPORTERS.values()]
        cap = io.StringIO()
        old = sys.stdout
        sys.stdout = cap
        try:
            render_report(wrep, verbose=True)
        finally:
            sys.stdout = old
        blobs.append(cap.getvalue())
        leaked = [s for s in _DEMO_SECRETS if any(s in b for b in blobs)]
        if leaked:
            err(f"Secrets leaked in output: {len(leaked)} value(s)")
            rc = 3
        else:
            ok(f"No secrets leaked ({len(_DEMO_SECRETS)} planted values checked in "
               f"{len(blobs)} renderings).")
        try:
            json.loads(report_to_sarif(wrep))
            json.loads(report_to_json(wrep))
            ok("JSON / SARIF exports are valid JSON.")
        except ValueError as e:
            err(f"Invalid JSON export: {e}")
            rc = 3
        if verbose:
            section("Weak set — top actions")
            for f in top_actions(wrep, 8):
                print(f"  │ {sev_label(f['severity'])} {color(f['rule'], C.MAGENTA)} {f['title']}")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        if not tmp.exists():
            ok("Temporary fixtures removed.")
    print()
    if rc == 0:
        ok(color("DEMO PASSED", C.GREEN + C.BOLD))
    else:
        err("DEMO FAILED")
    return rc
