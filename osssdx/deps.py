

#!/usr/bin/env python3
# ============================================================
#       OSssdX — Offline SSSD / NSS / realmd Client Auditor
#    sssd.conf | nsswitch.conf | krb5.conf | realmd.conf
#     TLS | Credential Cache | Access Control | Kerberos
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0  — Professional Edition
#   License : GPL-3.0
#   Python  : 3.8+  (verified on 3.11)
#
#   Changelog v1.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Offline, read-only auditor for the Linux identity
#          *client* stack (SSSD, NSS, Kerberos, realmd)
#   [NEW]  sssd.conf parser with conf.d snippet merging,
#          per-domain analysis (ldap / ad / ipa / krb5 / proxy)
#   [NEW]  Transport checks — ldap:// without StartTLS,
#          tls_reqcert never/allow, TLS-disable kill switch
#   [NEW]  Credential exposure — plaintext / obfuscated bind
#          passwords (always masked), offline password caching
#   [NEW]  Access control — permit / missing access_provider,
#          empty simple allow lists, GPO permissive, min_id
#   [NEW]  nsswitch.conf — direct ldap/nis sources, ordering,
#          sudoers / automount source hygiene
#   [NEW]  krb5.conf — weak crypto, DES/RC4 enctypes, rdns,
#          DNS realm lookup, forwardable, lifetimes, PKINIT
#   [NEW]  realmd.conf — residual one-time passwords (masked),
#          automatic join, insecure home / shell defaults
#   [NEW]  File permission checks (sssd.conf, keytab, cache)
#   [NEW]  CWE + MITRE ATT&CK mapping, score & grade
#   [NEW]  Exports TXT / MD / JSON / CSV / SARIF 2.1.0
#   [NEW]  Hardened templates, rule catalogue, --explain
#   [NEW]  Self-test --demo with weak + hardened fixtures
# ============================================================

from __future__ import annotations

import argparse
import concurrent.futures as cf
import csv
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
