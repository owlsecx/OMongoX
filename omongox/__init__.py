# OMongoX — Offline MongoDB Configuration Auditor
# Audits a MongoDB deployment off disk and read-only: a tolerant
# YAML-subset parser (no PyYAML) plus a legacy `key = value` INI
# parser build a config model, then checks network exposure (bindIp,
# port, no-auth), authentication and cluster/replica-set internal
# auth (keyfile strength, x.509), TLS, server-side JavaScript, legacy
# wire interfaces, profiling / log data exposure, encryption at rest,
# auditing, process parameters & expansions, config-file permissions,
# parser hygiene and systemd units — mapping each finding to the CIS
# MongoDB Benchmark, CWE and MITRE ATT&CK, with a score, an A–F grade,
# hardened templates and TXT / MD / JSON / CSV / SARIF export.
# Standard library only.

__version__ = "1.0"
__author__  = "khaled.s.haddad"
__website__ = "owlsec.org"
__license__ = "GPL-3.0"
