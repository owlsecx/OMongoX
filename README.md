<h1 align="center">🦉 OMongoX</h1>

<p align="center"><b>Offline MongoDB Configuration Auditor</b><br/>
bindIp / auth · keyfile &amp; x.509 cluster auth · TLS · server-side JS · encryption at rest · CIS Benchmark</p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OScan-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OMongoX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only databases you own or are explicitly permitted to assess. Unauthorised use is illegal.

## 📌 Overview

> 🔓 Fully open source (GNU GPL-3.0) · pure Python standard library · no runtime dependencies.

OMongoX audits a MongoDB deployment from its configuration on disk, strictly
read-only. A tolerant YAML-subset parser (no PyYAML) plus a legacy `key = value`
INI parser build a configuration model, which is then checked for network
exposure (`bindIp`, port, no-auth), authentication and cluster / replica-set
internal auth (keyfile strength, x.509), TLS, server-side JavaScript, legacy wire
interfaces, profiling / log data exposure, encryption at rest, auditing, process
parameters and expansions, config-file permissions, parser hygiene and systemd
units. Each finding maps to the CIS MongoDB Benchmark, a CWE and a MITRE ATT&CK
technique, is scored into an A–F grade, and can be exported as TXT / Markdown /
JSON / CSV / SARIF, with a hardened template included.

## 💭 Why I built this

An exposed MongoDB with `bindIp: 0.0.0.0` and no auth is a classic data-breach
headline, and the subtler ones — a weak replica-set keyfile, JavaScript left
enabled, no encryption at rest, localhost auth bypass — hide in the config. I
wanted one offline pass that parses `mongod.conf` (old and new formats) without
any driver, checks it against the CIS benchmark, and produces a gradeable report
plus the hardened config to fix it — without connecting to the database.

## ✨ Features

- **Parsers** — tolerant YAML-subset (no PyYAML) and legacy INI config model
- **Network** — `bindIp`, port, no-auth exposure
- **Authentication** — authorization, localhost bypass, SCRAM
- **Cluster / replica-set** internal auth — keyfile strength, x.509
- **TLS**, **server-side JavaScript**, **legacy interfaces**
- **Profiling / log** data exposure, **encryption at rest**
- **Auditing & logging**, process parameters & expansions
- **Config-file permissions**, parser hygiene, **systemd units** (`--root` aware)
- **Framework mapping** — CIS MongoDB Benchmark + CWE + MITRE ATT&CK, A–F grade
- **Exports** — TXT / Markdown / JSON / CSV / SARIF, `--fail-on` CI gate
- **Hardened template** (`--template`), rule catalogue (`--list-rules` / `--explain`)
- **Self-test** (`--demo`) with an insecure sample deployment
- Interactive menu-driven TUI and a full non-interactive CLI

## ⚙️ Requirements

- **Linux**
- Prebuilt binary: nothing else needed
- From source: Python 3.8+, standard library only

## 📥 Install

```bash
git clone https://github.com/owlsecx/OMongoX.git
cd OMongoX
pip install .          # installs the `OMongoX` command
# or: python3 -m omongox
```

## 🚀 Usage

```bash
OMongoX                                          # interactive menu
OMongoX --demo                                   # insecure sample deployment
OMongoX --conf /etc/mongod.conf                  # audit a config file
OMongoX --root ./rootfs --scan                   # audit an extracted tree
OMongoX --conf mongod.conf --format sarif -o out.sarif --fail-on high
OMongoX --template | --explain MGX-001 | --list-rules | --version
```

## 🗂️ Project layout

A Python package (`omongox/`): `identity_constants`, `colour_design_system`,
`banner`, `ui_primitives`, `config`, `finding_model`, `rule_catalogue`,
`knowledge_base`, `path_helpers`, `yaml_parser`, `ini_parser`, `config_model`,
`secret_masking`, `check_helpers`, the check modules (`checks_network`,
`checks_auth`, `checks_tls`, `checks_data_exposure`, `checks_system`),
`discovery`, `audit_scoring`, `rendering`, `exports`, `save_clipboard`,
`demo_selftest`, `hardened_template`, `interactive_modules`, `main_menu`,
`cli_non_interactive_mode` and `entry_point`.

## 📦 Part of OwlSec Toolkit

275+ original security and privacy tools — [owlsec.org](https://owlsec.org).

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC — [GNU GPL-3.0](LICENSE).
