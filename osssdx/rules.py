

from __future__ import annotations
from .deps import Any, Dict, List

# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE
# ═══════════════════════════════════════════════════════════════

RULES: Dict[str, Dict[str, str]] = {}

def _rule(rid: str, sev: str, cat: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str) -> None:
    RULES[rid] = {
        "id": rid, "severity": sev, "category": cat, "title": title,
        "cwe": cwe, "mitre": mitre, "description": desc, "fix": fix,
    }

# ── [sssd] core ────────────────────────────────────────────────
_rule("SSG-001", "low", "sssd-core", "config_file_version missing or not 2",
      "CWE-1188", "-",
      "Without config_file_version = 2 older SSSD releases refuse to start or fall back "
      "to legacy parsing; modern releases silently assume defaults. Explicit versioning "
      "documents intent and avoids surprises during upgrades.",
      "Add 'config_file_version = 2' to the [sssd] section.")
_rule("SSG-002", "medium", "sssd-core", "[sssd] domains list empty or missing",
      "CWE-1188", "-",
      "SSSD with no domains configured serves no identities; on some releases the "
      "implicit files domain becomes the only source. This is usually a broken or "
      "half-migrated configuration that operators 'fix' by enabling insecure fallbacks.",
      "Set 'domains = <your.domain>' listing every [domain/...] section you intend to use.")
_rule("SSG-003", "low", "sssd-core", "enable_files_domain combined with remote domains",
      "CWE-284", "T1136.001",
      "The implicit files domain is consulted before remote domains. Combined with remote "
      "providers it can mask directory accounts with stale local ones and complicates "
      "access-control reasoning.",
      "Set 'enable_files_domain = false' unless the files provider is a deliberate design choice.")
_rule("SSG-004", "medium", "sssd-core", "services list missing nss and/or pam",
      "CWE-1188", "-",
      "If nss or pam responders are not listed (and not socket-activated) identity or "
      "authentication silently falls through to other NSS/PAM modules such as pam_unix or nss_ldap.",
      "Set 'services = nss, pam' (plus sudo, ssh, autofs, ifp as required) or enable socket activation.")
_rule("SSG-005", "medium", "logging", "debug_level >= 6 (verbose logs may expose secrets)",
      "CWE-532", "T1552.001",
      "At debug_level 6+ SSSD logs full LDAP filters, search results, PAM conversations and "
      "Kerberos details into /var/log/sssd. Logs are frequently shipped off-host and readable "
      "by support staff, leaking user attributes and occasionally credential material.",
      "Use 'debug_level = 2' (or 0x0070) in production; raise only temporarily with sssctl debug-level.")
_rule("SSG-006", "medium", "sssd-core", "domain listed in [sssd] domains has no [domain/...] section",
      "CWE-1188", "-",
      "A domain name in the domains list without a matching section causes SSSD to fail to start "
      "or skip the domain, often leading admins to add insecure fallbacks.",
      "Create the matching [domain/NAME] section or remove the name from 'domains'.")
_rule("SSG-007", "medium", "cache", "offline_credentials_expiration = 0 (cached logins never expire)",
      "CWE-613", "T1003",
      "With cache_credentials enabled, offline_credentials_expiration = 0 lets a cached password "
      "hash authenticate forever while the host is offline, even for users disabled in the directory.",
      "Set '[pam] offline_credentials_expiration = 1..7' (days).")
_rule("SSG-008", "medium", "cache", "offline_failed_login_attempts = 0 (unlimited offline guessing)",
      "CWE-307", "T1110.001",
      "When offline, SSSD validates passwords against the local cached hash. Unlimited attempts "
      "allow online-speed guessing against cached accounts.",
      "Set '[pam] offline_failed_login_attempts = 3' and 'offline_failed_login_delay = 5'.")
_rule("SSG-009", "medium", "access", "[nss] filter_users does not include root",
      "CWE-284", "T1078.002",
      "Without filtering root the directory can be asked for (and could supply) a 'root' entry. "
      "A malicious or compromised directory object named root may shadow or confuse local identity.",
      "Set '[nss] filter_users = root' and 'filter_groups = root'.")
_rule("SSG-010", "high", "certmap", "certificate_verification disables OCSP / verification",
      "CWE-295", "T1556",
      "certificate_verification = no_verification (or no_ocsp without CRLs) means revoked or forged "
      "smart-card certificates are accepted for login.",
      "Remove 'no_verification'; keep OCSP enabled or supply CRLs via 'crl_file'.")
_rule("SSG-011", "low", "sssd-core", "sudo_provider configured but sudo responder not enabled",
      "CWE-1188", "-",
      "A domain defines sudo rules retrieval while the [sssd] services list lacks 'sudo'; "
      "operators then often fall back to sudoers: ldap with weaker transport.",
      "Add 'sudo' to services (or enable sssd-sudo.socket) and 'sudoers: files sss' to nsswitch.conf.")
_rule("SSG-012", "low", "sssd-core", "smart-card / ssh responder not enabled while expected",
      "CWE-1188", "-",
      "pam_cert_auth or ldap_user_ssh_public_key is configured but the ssh/pam certificate path is "
      "not served — users fall back to passwords, weakening MFA posture.",
      "Add 'ssh' to services and ensure pam_cert_auth = True with p11_child configured.")
_rule("SSG-013", "low", "cache", "memcache_timeout very long",
      "CWE-613", "-",
      "The fast in-memory cache serves NSS answers without consulting the backend. Very long "
      "timeouts delay propagation of disabled accounts and group removals.",
      "Keep '[nss] memcache_timeout' at the default (300) or below.")
_rule("SSG-014", "info", "sssd-core", "Implicit SSSD service user = root",
      "CWE-250", "-",
      "SSSD runs its responders as root. Recent releases support 'user = sssd' to drop privileges "
      "in responders (where supported by the distribution).",
      "Where supported, set '[sssd] user = sssd'.")

# ── domain transport ──────────────────────────────────────────
_rule("SSD-001", "high", "transport", "ldap:// URI without StartTLS (cleartext LDAP)",
      "CWE-319", "T1040",
      "Identity lookups, group memberships and — for auth_provider=ldap — user passwords are sent "
      "in cleartext. Any on-path attacker can sniff binds or inject forged identity data.",
      "Use 'ldaps://' URIs or set 'ldap_id_use_start_tls = true' with 'ldap_tls_reqcert = demand'.")
_rule("SSD-002", "high", "transport", "ldap_tls_reqcert = never / allow (no server validation)",
      "CWE-295", "T1557",
      "TLS is negotiated but the server certificate is not validated (or failures are ignored). "
      "An attacker can MITM the LDAP connection, harvest bind credentials and forge identities.",
      "Set 'ldap_tls_reqcert = demand' and 'ldap_tls_cacert = /etc/pki/tls/certs/ca-bundle.crt'.")
_rule("SSD-003", "medium", "transport", "ldap_tls_reqcert = try (validation failures tolerated)",
      "CWE-295", "T1557",
      "'try' aborts only when a bad certificate is presented; it accepts sessions where no "
      "certificate is presented at all.",
      "Set 'ldap_tls_reqcert = demand'.")
_rule("SSD-004", "high", "secrets", "ldap_default_authtok stored in plaintext",
      "CWE-256", "T1552.001",
      "The bind DN password sits in sssd.conf in cleartext. Anyone able to read the file, a "
      "backup, a config-management repo or a support bundle obtains a directory credential.",
      "Use SASL/GSSAPI with a keytab (ldap_sasl_mech = GSSAPI) or at minimum restrict the file to "
      "0600 root and rotate the bind password; avoid committing it to version control.")
_rule("SSD-005", "medium", "secrets", "ldap_default_authtok_type = obfuscated_password",
      "CWE-261", "T1552.001",
      "sss_obfuscate is reversible encoding, not encryption. Public tools decode it instantly.",
      "Replace with GSSAPI/keytab binding or treat the value as plaintext and protect accordingly.")
_rule("SSD-006", "medium", "transport", "ldap_id_use_start_tls explicitly disabled",
      "CWE-319", "T1040",
      "StartTLS has been explicitly switched off for identity lookups.",
      "Set 'ldap_id_use_start_tls = true' or use ldaps:// URIs.")
_rule("SSD-007", "critical", "transport", "ldap_auth_disable_tls_never_use_in_production = true",
      "CWE-319", "T1040",
      "This kill switch makes SSSD send LDAP simple-bind *user passwords* over unencrypted "
      "connections. Every login leaks the user's password to the network.",
      "Remove the option entirely and configure TLS (ldaps:// or StartTLS with reqcert=demand).")
_rule("SSD-008", "low", "transport", "ad_use_ldaps = false (relies on SASL sign/seal only)",
      "CWE-319", "T1557",
      "With AD providers SSSD protects traffic with GSSAPI sign & seal; explicitly disabling LDAPS "
      "is acceptable only when ldap_sasl channel binding is enforced. Domains enforcing LDAP "
      "channel binding / LDAPS-only will also break.",
      "Prefer 'ad_use_ldaps = true' where DCs have valid certificates.")
_rule("SSD-009", "medium", "transport", "TLS enabled but no ldap_tls_cacert / cacertdir",
      "CWE-295", "-",
      "Validation relies on the OpenLDAP system defaults which may be empty on minimal hosts, "
      "tempting admins to downgrade reqcert.",
      "Set 'ldap_tls_cacert' or 'ldap_tls_cacertdir' explicitly to the organisation CA.")
_rule("SSD-010", "medium", "transport", "Weak ldap_tls_cipher_suite",
      "CWE-327", "T1040",
      "The configured cipher string enables NULL/EXPORT/RC4/DES/3DES/MD5 or anonymous suites.",
      "Use a modern policy, e.g. 'ldap_tls_cipher_suite = HIGH:!aNULL:!MD5:!RC4:!3DES' or rely "
      "on system crypto-policies.")
_rule("SSD-011", "medium", "transport", "SASL minimum SSF of 0 / SASL without integrity",
      "CWE-319", "T1557",
      "ldap_sasl_minssf = 0 allows GSSAPI binds without integrity or confidentiality protection.",
      "Set 'ldap_sasl_minssf = 56' (or higher).")

# ── credentials & cache ───────────────────────────────────────
_rule("SSD-020", "high", "cache", "krb5_store_password_if_offline with cache_credentials",
      "CWE-257", "T1003",
      "SSSD stores the user's *cleartext* password in the kernel keyring while offline so it can "
      "obtain a TGT later, in addition to the cached hash in /var/lib/sss/db. Root-level "
      "attackers dump both (SSSD cache_*.ldb hashes are crackable offline, keyring yields plaintext).",
      "Set 'krb5_store_password_if_offline = false'; keep cache_credentials only on laptops "
      "with offline_credentials_expiration bounded.")
_rule("SSD-021", "low", "cache", "cache_credentials = true (offline hash cache)",
      "CWE-916", "T1003",
      "Password hashes (salted SHA-512) of every user who logged in are stored in "
      "/var/lib/sss/db/cache_<domain>.ldb. Tools extract them for offline cracking.",
      "Disable on servers ('cache_credentials = false'); on laptops bound the lifetime with "
      "'[pam] offline_credentials_expiration'.")
_rule("SSD-022", "medium", "cache", "entry_cache_timeout excessively long",
      "CWE-613", "T1078.002",
      "Cached identity entries are trusted for a long time; users removed from privileged "
      "groups keep that membership on the host until the cache expires.",
      "Keep entry_cache_timeout at 5400 (default) or below one day.")
_rule("SSD-023", "low", "cache", "refresh_expired_interval disabled with long cache timeout",
      "CWE-613", "-",
      "Without background refresh, long entry_cache_timeout values make stale data even more likely.",
      "Set 'refresh_expired_interval' to ~75% of entry_cache_timeout.")

# ── exposure ──────────────────────────────────────────────────
_rule("SSD-030", "medium", "exposure", "enumerate = true",
      "CWE-200", "T1087.002",
      "Enumeration downloads every user and group into the local cache and exposes them via "
      "getent passwd / group to any local user, aiding reconnaissance; on large directories it "
      "causes heavy LDAP load and DoS-like startup delays.",
      "Set 'enumerate = false' (default).")
_rule("SSD-031", "low", "exposure", "ignore_group_members = true",
      "CWE-863", "-",
      "Group membership lists are hidden from NSS. Tools relying on getent group members "
      "(e.g. some sudo/ACL audits) see empty groups, hiding privileged memberships.",
      "Only enable for very large directories and document the impact on audits.")
_rule("SSD-032", "low", "exposure", "ldap_enumeration_search_timeout very high",
      "CWE-400", "-",
      "Long enumeration searches tie up the backend and the directory server.",
      "Keep 'ldap_enumeration_search_timeout' at 60 seconds or less.")
_rule("SSD-033", "medium", "exposure", "ldap_referrals enabled",
      "CWE-610", "T1557",
      "Chasing referrals lets a directory redirect the client to arbitrary LDAP servers, "
      "possibly over weaker transport.",
      "Set 'ldap_referrals = false' unless referrals are explicitly required.")
_rule("SSD-034", "low", "exposure", "use_fully_qualified_names = false with multiple domains",
      "CWE-706", "T1078.002",
      "Short names across several domains can collide, so 'alice' may resolve to an account in "
      "an untrusted domain.",
      "Set 'use_fully_qualified_names = true' when more than one domain is configured.")

# ── access control ────────────────────────────────────────────
_rule("SSD-040", "critical", "access", "access_provider = permit (every directory user may log in)",
      "CWE-284", "T1078.002",
      "Any account resolvable through the directory is allowed to log in to this host. A single "
      "compromised low-privilege directory account grants shell access everywhere.",
      "Use 'access_provider = simple' with explicit allow lists, 'ldap' with ldap_access_filter, "
      "or 'ad'/'ipa' with GPO/HBAC enforcement.")
_rule("SSD-041", "high", "access", "access_provider missing (defaults to permit for ldap/krb5)",
      "CWE-284", "T1078.002",
      "For id_provider=ldap/proxy/krb5 the default access_provider is permit, allowing every "
      "directory user.",
      "Set an explicit access_provider (simple / ldap with ldap_access_filter).")
_rule("SSD-042", "high", "access", "access_provider = simple with no allow/deny lists",
      "CWE-284", "T1078.002",
      "If simple_allow_users and simple_allow_groups are both empty, the simple provider permits "
      "every user not explicitly denied.",
      "Populate 'simple_allow_groups = linux-admins@example.com' (and/or simple_allow_users).")
_rule("SSD-043", "medium", "access", "access_provider = ldap without ldap_access_filter",
      "CWE-284", "T1078.002",
      "The ldap access provider without a filter (and without expire/ppolicy order) grants all users.",
      "Define 'ldap_access_filter = (memberOf=cn=linux-login,ou=groups,dc=example,dc=com)'.")
_rule("SSD-044", "medium", "access", "ad_gpo_access_control = disabled / permissive",
      "CWE-284", "T1484.001",
      "GPO-based logon rights (Allow log on locally / via RDP) are ignored or only logged.",
      "Set 'ad_gpo_access_control = enforcing'.")
_rule("SSD-045", "medium", "access", "min_id allows low/system UIDs from the directory",
      "CWE-269", "T1078.002",
      "min_id below 1000 (or 0) lets the directory supply accounts with system or root-level "
      "UIDs/GIDs, enabling privilege escalation via a rogue directory entry.",
      "Set 'min_id = 1000' (or the start of your directory ID range).")
_rule("SSD-046", "medium", "access", "auth_provider = none / proxy",
      "CWE-287", "T1556",
      "Authentication is disabled or delegated to a legacy PAM stack through the proxy provider.",
      "Use auth_provider = krb5 / ldap / ad / ipa with TLS.")
_rule("SSD-047", "low", "access", "id_provider proxy / files / local (legacy)",
      "CWE-1104", "-",
      "Legacy providers bypass much of SSSD's hardening (TLS checks, access providers).",
      "Migrate to native ldap / ad / ipa providers.")
_rule("SSD-048", "low", "access", "sudo rules refresh interval very long",
      "CWE-613", "T1548.003",
      "ldap_sudo_full_refresh_interval / smart refresh set very high: revoked sudo rights "
      "remain usable for a long time.",
      "Keep ldap_sudo_full_refresh_interval <= 21600 and smart refresh <= 900.")
_rule("SSD-049", "medium", "access", "dyndns_update without secure (GSS-TSIG) authentication",
      "CWE-306", "T1557",
      "dyndns_auth = none sends unauthenticated DNS UPDATEs; any host could claim this client's "
      "name, and DNS servers accepting them enable spoofing.",
      "Use 'dyndns_auth = GSS-TSIG' (default) and require secure updates on the DNS zone.")
_rule("SSD-050", "high", "kerberos", "krb5_validate = false (KDC spoofing)",
      "CWE-290", "T1558",
      "Without TGT validation against the host keytab an attacker controlling DNS/KDC traffic can "
      "issue a TGT for any password and log in as any user.",
      "Set 'krb5_validate = true' and provision /etc/krb5.keytab.")
_rule("SSD-051", "low", "kerberos", "krb5_use_fast = never",
      "CWE-326", "T1558.004",
      "FAST armoring protects pre-authentication from offline AS-REP style cracking.",
      "Set 'krb5_use_fast = try' (or demand where supported by all KDCs).")
_rule("SSD-052", "low", "access", "ldap_pwd_policy = none",
      "CWE-521", "-",
      "Password expiry/policy from the directory is not evaluated client-side.",
      "Set 'ldap_pwd_policy = shadow' or 'mit_kerberos' and ldap_access_order = filter, expire.")

# ── home / shell ──────────────────────────────────────────────
_rule("SSD-060", "high", "homedir", "fallback/override homedir under /tmp or world-writable path",
      "CWE-379", "T1574",
      "Home directories in /tmp (or /var/tmp, /dev/shm) are pre-creatable by any local user, "
      "enabling dotfile planting (.bashrc, .ssh/authorized_keys) and symlink attacks.",
      "Use 'fallback_homedir = /home/%u@%d' (or /home/%u).")
_rule("SSD-061", "medium", "homedir", "override_homedir is a static path (shared home)",
      "CWE-732", "T1574",
      "override_homedir without %u/%d/%f/%U tokens forces all users into one shared directory.",
      "Include per-user tokens, e.g. 'override_homedir = /home/%d/%u'.")
_rule("SSD-062", "low", "homedir", "default_shell/override_shell forces interactive shell for all",
      "CWE-250", "T1059.004",
      "Every directory account (including service accounts) gets an interactive shell.",
      "Prefer directory-provided loginShell, or restrict via access control and 'shell_fallback'.")

# ── certmap ───────────────────────────────────────────────────
_rule("SSD-070", "high", "certmap", "certificate mapping rule without matchrule",
      "CWE-287", "T1556",
      "A [certmap/...] rule without matchrule applies to certificates from any issuer.",
      "Add 'matchrule = <ISSUER>^CN=Corp Issuing CA,...$<EKU>clientAuth'.")
_rule("SSD-071", "medium", "certmap", "weak certificate mapping (issuer-only / wildcard subject)",
      "CWE-287", "T1556",
      "matchrule only pins the issuer, or maprule maps by a loosely matched subject/CN.",
      "Bind certs to accounts with altSecurityIdentities-style exact maprules and EKU checks.")

# ── nsswitch ──────────────────────────────────────────────────
_rule("NSS-001", "medium", "nss", "passwd/group/shadow resolved via nss_ldap directly",
      "CWE-319", "T1040",
      "Direct 'ldap' NSS sources (nss_ldap/nslcd) bypass SSSD caching, access control and its "
      "TLS policy — commonly configured without TLS validation.",
      "Replace 'ldap' with 'sss' (e.g. 'passwd: files sss').")
_rule("NSS-002", "low", "nss", "SSSD configured but nsswitch passwd/group lacks sss",
      "CWE-1188", "-",
      "SSSD domains exist but are not used for identity, or another NSS module is used instead.",
      "Set 'passwd: files sss' and 'group: files sss' (authselect select sssd).")
_rule("NSS-003", "medium", "nss", "remote source listed before files",
      "CWE-706", "T1078.002",
      "Placing sss/ldap before files lets the directory shadow local accounts such as root or "
      "service users.",
      "Always list 'files' first: 'passwd: files sss'.")
_rule("NSS-004", "low", "nss", "sudoers source missing sss while SSSD sudo is configured",
      "CWE-1188", "T1548.003",
      "sudo_provider is configured but nsswitch.conf does not consult sss for sudoers.",
      "Set 'sudoers: files sss'.")
_rule("NSS-005", "medium", "nss", "sudoers resolved via ldap directly",
      "CWE-319", "T1548.003",
      "sudo-ldap queries the directory itself, often over cleartext or unvalidated TLS.",
      "Use 'sudoers: files sss' with SSSD sudo_provider.")
_rule("NSS-006", "medium", "nss", "NIS / NIS+ / compat-nis source in use",
      "CWE-319", "T1040",
      "NIS transmits password hashes in cleartext and is trivially spoofable.",
      "Migrate to SSSD with LDAP over TLS / Kerberos.")
_rule("NSS-007", "low", "nss", "files missing from passwd/group/hosts database",
      "CWE-1188", "-",
      "Without 'files' local accounts (root) and /etc/hosts are not consulted; outages of the "
      "directory can lock out administrators.",
      "Add 'files' first in passwd, group, shadow and hosts.")
_rule("NSS-008", "low", "nss", "automount / netgroup / services via ldap directly",
      "CWE-319", "-",
      "Auxiliary maps resolved via nss_ldap bypass SSSD TLS policy.",
      "Use 'sss' for automount and netgroup.")

# ── krb5.conf ─────────────────────────────────────────────────
_rule("KRB-001", "high", "kerberos", "allow_weak_crypto = true",
      "CWE-327", "T1558",
      "Re-enables single-DES and other broken enctypes for tickets and keys.",
      "Remove 'allow_weak_crypto' or set it to false.")
_rule("KRB-002", "high", "kerberos", "DES / RC4 (arcfour) enctypes permitted",
      "CWE-327", "T1558.003",
      "RC4-HMAC tickets are the classic Kerberoasting target (hashcat 13100) and DES is broken. "
      "Allowing them on the client lets attackers downgrade ticket encryption.",
      "permitted_enctypes = aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128 "
      "aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96")
_rule("KRB-003", "low", "kerberos", "dns_canonicalize_hostname = true",
      "CWE-350", "T1557",
      "Service hostnames are canonicalised through (unauthenticated) DNS, so a DNS spoofer can "
      "redirect service ticket requests.",
      "Set 'dns_canonicalize_hostname = fallback' (krb5 >= 1.18) or false.")
_rule("KRB-004", "low", "kerberos", "rdns = true (reverse DNS used for principals)",
      "CWE-350", "T1557",
      "Reverse lookups are spoofable; attackers controlling PTR records influence the service "
      "principal the client requests.",
      "Set 'rdns = false'.")
_rule("KRB-005", "low", "kerberos", "forwardable = true by default",
      "CWE-266", "T1558",
      "Every TGT is forwardable; delegation to any host the user SSHes into exposes a reusable "
      "TGT on that host.",
      "Set 'forwardable = false' and enable per-host via GSSAPIDelegateCredentials only where needed.")
_rule("KRB-006", "low", "kerberos", "ticket_lifetime / renew_lifetime too long",
      "CWE-613", "T1558",
      "Long-lived or long-renewable tickets extend the window for stolen ccache reuse (pass-the-ticket).",
      "ticket_lifetime = 10h (<=24h) and renew_lifetime = 7d.")
_rule("KRB-007", "medium", "kerberos", "dns_lookup_realm = true",
      "CWE-350", "T1557",
      "Realm determination via unauthenticated DNS TXT records can be spoofed.",
      "Set 'dns_lookup_realm = false' and define [domain_realm] mappings.")
_rule("KRB-008", "medium", "kerberos", "PKINIT without anchors / CRL checking",
      "CWE-295", "T1556",
      "PKINIT is configured without pkinit_anchors or with pkinit_require_crl_checking = false; "
      "revoked smart cards or rogue KDC certs may be accepted.",
      "Set 'pkinit_anchors = FILE:/etc/pki/ca.pem', 'pkinit_kdc_hostname' and "
      "'pkinit_require_crl_checking = true'.")
_rule("KRB-009", "medium", "kerberos", "Credential cache in shared /tmp FILE: location",
      "CWE-379", "T1558",
      "FILE:/tmp/krb5cc_%{uid} caches are discoverable and survive logout; root (or a compromised "
      "service) can steal and replay them (pass-the-ticket).",
      "Use 'default_ccache_name = KEYRING:persistent:%{uid}' or KCM:.")
_rule("KRB-010", "medium", "kerberos", "verify_ap_req_nofail = false",
      "CWE-290", "T1558",
      "Initial credential verification against the keytab is skipped if no keytab key exists, "
      "allowing KDC spoofing.",
      "Set 'verify_ap_req_nofail = true' once the host keytab is provisioned.")
_rule("KRB-011", "low", "kerberos", "clockskew larger than 5 minutes",
      "CWE-294", "T1558",
      "A larger skew widens the replay window for captured authenticators.",
      "Keep 'clockskew = 300' and run chrony/ntpd.")
_rule("KRB-012", "info", "kerberos", "default_realm not set",
      "CWE-1188", "-",
      "Clients guess the realm; combined with DNS lookups this may be spoofed.",
      "Set 'default_realm = EXAMPLE.COM'.")
_rule("KRB-013", "low", "kerberos", "udp_preference_limit allows UDP",
      "CWE-940", "-",
      "Kerberos over UDP is easier to spoof and suffers fragmentation with PAC-heavy tickets.",
      "Set 'udp_preference_limit = 0' to force TCP.")

# ── realmd ────────────────────────────────────────────────────
_rule("RLM-001", "high", "realmd", "Residual join password / one-time password in realmd.conf",
      "CWE-256", "T1552.001",
      "A one-time or administrator password used for joining remains on disk. Reusable OTPs or "
      "admin passwords allow re-joining rogue machines or domain compromise.",
      "Remove the password key, use 'realm join --one-time-password' interactively and rotate it.")
_rule("RLM-002", "low", "realmd", "automatic-install / automatic join enabled",
      "CWE-1188", "-",
      "realmd automatically installs packages and joins with whatever discovery returns; DNS "
      "spoofing during discovery can redirect the join.",
      "Set 'automatic-install = no' and join explicitly with a verified server.")
_rule("RLM-003", "info", "realmd", "manage-system = yes",
      "CWE-1188", "-",
      "realmd may modify system settings (hostname, PAM/NSS) from directory policy.",
      "Set 'manage-system = no' if configuration is centrally managed (Ansible/Puppet).")
_rule("RLM-004", "high", "homedir", "realmd default-home under /tmp or world-writable path",
      "CWE-379", "T1574",
      "Joined domains inherit a home directory template in a world-writable location.",
      "Set 'default-home = /home/%U' (or /home/%D/%U).")
_rule("RLM-005", "low", "homedir", "realmd default-shell forces /bin/bash for all users",
      "CWE-250", "T1059.004",
      "Every domain account receives an interactive shell.",
      "Restrict logins with 'realm permit -g' and consider a restricted default shell.")
_rule("RLM-006", "low", "realmd", "fully-qualified-names = no",
      "CWE-706", "T1078.002",
      "Short names may collide with local accounts or accounts from other trusted domains.",
      "Set 'fully-qualified-names = yes'.")

# ── permissions ───────────────────────────────────────────────
_rule("FPM-001", "high", "perms", "sssd.conf not 0600 / not owned by root",
      "CWE-732", "T1552.001",
      "SSSD refuses group/world-readable configs, but snippets or copies may still leak bind "
      "passwords; non-root ownership allows tampering with providers.",
      "chown root:root /etc/sssd/sssd.conf /etc/sssd/conf.d/*; chmod 0600 them.")
_rule("FPM-002", "critical", "perms", "Host keytab readable by non-root",
      "CWE-732", "T1558",
      "/etc/krb5.keytab holds the machine account keys; readers can forge silver tickets for host "
      "services and impersonate the machine.",
      "chown root:root /etc/krb5.keytab; chmod 0600 /etc/krb5.keytab.")
_rule("FPM-003", "high", "perms", "SSSD cache database readable by non-root",
      "CWE-732", "T1003",
      "/var/lib/sss/db/*.ldb contains cached password hashes and full identity data.",
      "chmod 0700 /var/lib/sss/db; chmod 0600 /var/lib/sss/db/*.ldb.")
_rule("FPM-004", "medium", "perms", "realmd.conf / krb5.conf writable by non-root",
      "CWE-732", "T1556",
      "Writable client configuration lets local users redirect KDC/realm lookups.",
      "chown root:root and chmod 0644 (0600 if secrets present).")

RULE_ORDER: List[str] = sorted(RULES.keys())

def make_finding(rid: str, file: str = "", line: int = 0, section: str = "",
                 evidence: str = "", detail: str = "", severity: str = "") -> Dict[str, Any]:
    r = RULES[rid]
    return {
        "rule": rid,
        "severity": severity or r["severity"],
        "category": r["category"],
        "title": r["title"],
        "file": file,
        "line": int(line or 0),
        "section": section,
        "evidence": evidence,
        "detail": detail or r["description"],
        "cwe": r["cwe"],
        "mitre": r["mitre"],
        "fix": r["fix"],
    }
