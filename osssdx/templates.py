

from __future__ import annotations
from .deps import Dict, Tuple

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

def tpl_sssd_ldap(domain: str = "example.com", base: str = "dc=example,dc=com") -> str:
    return f"""# OSssdX hardened sssd.conf — LDAP + Kerberos ({domain})
# install: install -m 0600 -o root -g root sssd.conf /etc/sssd/sssd.conf
[sssd]
config_file_version = 2
services = nss, pam, sudo, ssh
domains = {domain}
enable_files_domain = false
debug_level = 2

[nss]
filter_users = root
filter_groups = root
memcache_timeout = 300

[pam]
offline_credentials_expiration = 3
offline_failed_login_attempts = 3
offline_failed_login_delay = 5

[domain/{domain}]
id_provider = ldap
auth_provider = krb5
chpass_provider = krb5
access_provider = ldap
sudo_provider = ldap
ldap_uri = ldaps://ldap1.{domain}, ldaps://ldap2.{domain}
ldap_search_base = {base}
ldap_tls_reqcert = demand
ldap_tls_cacert = /etc/pki/tls/certs/ca-bundle.crt
ldap_sasl_mech = GSSAPI
ldap_sasl_minssf = 56
ldap_access_order = filter, expire
ldap_access_filter = (memberOf=cn=linux-login,ou=groups,{base})
ldap_referrals = false
ldap_sudo_full_refresh_interval = 21600
ldap_sudo_smart_refresh_interval = 900
krb5_realm = {domain.upper()}
krb5_server = kdc1.{domain}, kdc2.{domain}
krb5_validate = true
krb5_use_fast = try
krb5_store_password_if_offline = false
cache_credentials = false
enumerate = false
entry_cache_timeout = 5400
refresh_expired_interval = 4050
min_id = 10000
use_fully_qualified_names = false
fallback_homedir = /home/%u
"""

def tpl_sssd_ad(domain: str = "corp.example.com") -> str:
    return f"""# OSssdX hardened sssd.conf — Active Directory ({domain})
[sssd]
config_file_version = 2
services = nss, pam, sudo, ssh
domains = {domain}
debug_level = 2

[nss]
filter_users = root
filter_groups = root

[pam]
offline_credentials_expiration = 3
offline_failed_login_attempts = 3
offline_failed_login_delay = 5

[domain/{domain}]
id_provider = ad
auth_provider = ad
access_provider = ad
ad_domain = {domain}
ad_use_ldaps = true
ad_gpo_access_control = enforcing
krb5_realm = {domain.upper()}
krb5_validate = true
krb5_store_password_if_offline = false
cache_credentials = true
enumerate = false
ldap_id_mapping = true
min_id = 200000
use_fully_qualified_names = true
fallback_homedir = /home/%d/%u
dyndns_update = true
dyndns_auth = GSS-TSIG
"""

TPL_NSSWITCH = """# OSssdX hardened nsswitch.conf (authselect select sssd with-sudo)
passwd:     files sss
shadow:     files
group:      files sss
hosts:      files dns myhostname
services:   files sss
netgroup:   files sss
automount:  files sss
sudoers:    files sss
"""

def tpl_krb5(realm: str = "EXAMPLE.COM") -> str:
    dom = realm.lower()
    return f"""# OSssdX hardened /etc/krb5.conf client
includedir /etc/krb5.conf.d/

[libdefaults]
    default_realm = {realm}
    dns_lookup_realm = false
    dns_lookup_kdc = true
    dns_canonicalize_hostname = fallback
    rdns = false
    forwardable = false
    ticket_lifetime = 10h
    renew_lifetime = 7d
    udp_preference_limit = 0
    clockskew = 300
    verify_ap_req_nofail = true
    default_ccache_name = KEYRING:persistent:%{{uid}}
    permitted_enctypes = aes256-cts-hmac-sha384-192 aes128-cts-hmac-sha256-128 aes256-cts-hmac-sha1-96 aes128-cts-hmac-sha1-96

[realms]
    {realm} = {{
        kdc = kdc1.{dom}
        kdc = kdc2.{dom}
        admin_server = kdc1.{dom}
        pkinit_anchors = FILE:/etc/pki/ca-trust/source/anchors/corp-ca.pem
        pkinit_kdc_hostname = kdc1.{dom}
    }}

[domain_realm]
    .{dom} = {realm}
    {dom} = {realm}
"""

TPL_REALMD = """# OSssdX hardened /etc/realmd.conf
[service]
automatic-install = no

[users]
default-home = /home/%D/%U
default-shell = /bin/bash

[active-directory]
os-name = OWL Linux
default-client = sssd

[corp.example.com]
fully-qualified-names = yes
automatic-id-mapping = yes
manage-system = no
"""

TEMPLATES: Dict[str, Tuple[str, str]] = {
    "sssd-ldap": ("sssd.conf (LDAP + Kerberos)", "sssd.conf"),
    "sssd-ad":   ("sssd.conf (Active Directory)", "sssd.conf"),
    "nsswitch":  ("nsswitch.conf", "nsswitch.conf"),
    "krb5":      ("krb5.conf client", "krb5.conf"),
    "realmd":    ("realmd.conf", "realmd.conf"),
}

def render_template(name: str) -> str:
    if name == "sssd-ldap":
        return tpl_sssd_ldap()
    if name == "sssd-ad":
        return tpl_sssd_ad()
    if name == "nsswitch":
        return TPL_NSSWITCH
    if name == "krb5":
        return tpl_krb5()
    if name == "realmd":
        return TPL_REALMD
    raise KeyError(name)
