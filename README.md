<h1 align="center">🦉 OSssdX</h1>

<p align="center"><b>Offline SSSD / NSS / realmd Client Auditor</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000" alt="Platform Linux"/>
  <img src="https://img.shields.io/badge/Category-OCore-0a0a0a?style=flat-square&labelColor=b30000" alt="Category OCore"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0--only-0a0a0a?style=flat-square&labelColor=b30000" alt="License GPL-3.0-only"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000" alt="Python 3.8+"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000" alt="Version 1.0"/>
</p>

<p align="center"><a href="https://owlsec.org"><b>owlsec.org</b></a></p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use only on systems you own or have explicit written permission to test. Unauthorised use is illegal.

## 📌 Overview

OSssdX is an offline, read-only auditor for the Linux identity-client stack: SSSD, NSS, Kerberos and realmd. It parses sssd.conf (with conf.d merging and per-domain analysis), checks LDAP transport security, credential exposure, access-control gaps, nsswitch ordering and krb5 crypto. Secrets are always masked, findings are mapped to CWE and MITRE ATT&CK, and reports export to TXT, Markdown, JSON, CSV or SARIF.

---

## ✨ Features

- sssd.conf parser with conf.d snippet merging and per-domain analysis (ldap/ad/ipa/krb5/proxy)
- Transport checks: ldap:// without StartTLS, tls_reqcert never/allow, TLS-disable kill switch
- Credential exposure: plaintext/obfuscated bind passwords (masked) and offline password caching
- Access control: permit / missing access_provider, empty allow lists, permissive GPO, min_id
- nsswitch.conf source/ordering hygiene and krb5.conf weak-crypto (DES/RC4), rdns and lifetime checks
- File-permission checks, CWE+ATT&CK mapping, score/grade and TXT/MD/JSON/CSV/SARIF export

---

## ⚙️ Requirements

- **Linux**
- **Python 3.8+**, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OSssdX.git
cd OSssdX
pip install .          # installs the `OSssdX` command
# or run it without installing:
python3 -m osssdx
```

## 🚀 Usage

```bash
OSssdX                                  # interactive menu
OSssdX --scan -f sarif -o sssd.sarif
OSssdX --sssd /etc/sssd/sssd.conf --krb5 /etc/krb5.conf
OSssdX --root /mnt/image --fail-on high
OSssdX --demo
OSssdX --help

# without installing:
python3 -m osssdx --help
```

## 🗂️ Project layout

A Python package (`osssdx/`): `cli`, `config`, `constants`, `context`, `demo`, `deps`, `discovery`, `entry_point`, `explain`, `export`, `finding_model`, `interactive`, `krb5`, `masking`, `menu`, `nsswitch`, `parsers`, `permissions`, `realmd`, `render`, `rules`, `save`, `scoring`, `sssd`, `templates`, `ui`.

## 🤝 Feedback and security

Report suspected vulnerabilities privately to **team@owlsec.org**. See the [security policy](https://github.com/owlsecx/owl-os/blob/main/SECURITY.md).

For non-security bugs and suggestions, [open an issue](https://github.com/owlsecx/OSssdX/issues).

See [TRUST.md](https://github.com/owlsecx/owl-os/blob/main/TRUST.md) for release verification and licensing information.

## 📦 Part of OwlSec Toolkit

This tool is part of the [OwlSec collection](https://github.com/owlsecx/owl-os#tools) of 313 open-source tools. [Owl OS 1.0 Security Core](https://owlsec.org) includes 275+ original tools and 100+ industry-standard tools.

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU General Public License v3.0 only](LICENSE) (SPDX: `GPL-3.0-only`).
