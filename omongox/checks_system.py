from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import glob
import re

from .check_helpers import F
from .config import CONFIG
from .knowledge_base import SECRET_KEYS, _DANGEROUS_PARAMS, _TEMP_DIRS, _TRUE, _VALID_VALUES
from .path_helpers import Ctx, is_group_writable, is_world_readable, is_world_writable, mode_str
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUDITING / PROCESS / FILE PERMS / PARSER HYGIENE / SERVICE UNITS
# ═══════════════════════════════════════════════════════════════


def check_audit(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    ad = conf.sval("auditLog.destination").strip()
    if ad:
        out.append(F("MGX-206", conf, conf.line("auditLog.destination"), "auditLog " + ad))
        if ad.lower() == "file" and not conf.has("auditLog.path"):
            out.append(F("MGX-126", conf, conf.line("auditLog.destination"),
                         "auditLog.destination file without auditLog.path"))
    elif CONFIG.get("expect_audit", True):
        out.append(F("MGX-090", conf, 0, "no auditLog section"))
    dest = conf.sval("systemLog.destination").strip().lower()
    if not dest:
        out.append(F("MGX-091", conf, 0, "systemLog.destination unset (stdout)"))
    elif dest not in _VALID_VALUES["systemLog.destination"]:
        out.append(F("MGX-126", conf, conf.line("systemLog.destination"),
                     "systemLog.destination: " + dest))
    if dest == "file":
        if not conf.has("systemLog.path"):
            out.append(F("MGX-126", conf, conf.line("systemLog.destination"),
                         "destination file without systemLog.path"))
        if conf.bval("systemLog.logAppend") is not True:
            out.append(F("MGX-092", conf, conf.line("systemLog.logAppend"),
                         "logAppend " + (conf.sval("systemLog.logAppend") or "unset (default false)")))
    if conf.bval("systemLog.quiet"):
        out.append(F("MGX-093", conf, conf.line("systemLog.quiet"), "quiet: true"))
    if CONFIG.get("check_perms", True):
        for k in ("systemLog.path", "auditLog.path"):
            v = conf.sval(k).strip()
            if v and not v.startswith("__"):
                rp = conf.ctx.real(v, conf.path.parent)
                if rp.is_file() and is_world_readable(rp):
                    out.append(F("MGX-094", conf, conf.line(k), k + " " + v + " mode " +
                                 mode_str(rp), severity="medium" if k == "auditLog.path" else None))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — PROCESS, PARAMETERS & EXPANSIONS
# ═══════════════════════════════════════════════════════════════

def check_process(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for name, e in conf.setparams().items():
        ln = name.lower()
        rid, why = _DANGEROUS_PARAMS.get(ln, ("", ""))
        if not rid or rid == "MGX-022":
            continue
        v = e.text().strip().lower()
        if rid == "MGX-100":
            if v in _TRUE or v in ("1", "true"):
                out.append(F("MGX-100", conf, e.line, "setParameter " + name + ": " + e.text()))
            continue
        if v in _TRUE or v in ("1", "true"):
            out.append(F("MGX-104", conf, e.line, name + ": " + e.text() + " — " + why))
    for parent, kind, val, ln in conf.expansions():
        if kind == "__exec":
            out.append(F("MGX-101", conf, ln, parent + " ← __exec " + val[:80]))
            first = val.strip().split()[0] if val.strip() else ""
            if first.startswith("/"):
                rp = conf.ctx.real(first)
                if rp.exists() and (is_world_writable(rp) or is_group_writable(rp)):
                    out.append(F("MGX-101", conf, ln, "__exec target " + first + " mode " +
                                 mode_str(rp) + " (writable)", severity="critical",
                                 title="__exec program is writable by non-owners"))
        elif kind == "__rest":
            if val.lower().startswith("http://"):
                out.append(F("MGX-102", conf, ln, parent + " ← __rest " + val[:80]))
    pid = conf.sval("processManagement.pidFilePath").strip()
    if pid and any(pid.startswith(t + "/") for t in _TEMP_DIRS):
        out.append(F("MGX-103", conf, conf.line("processManagement.pidFilePath"),
                     "pidFilePath " + pid))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — FILE PERMISSIONS OF THE CONFIG ITSELF
# ═══════════════════════════════════════════════════════════════

def conf_has_secrets(conf: "MongoConf") -> List[str]:
    hits = []
    for k, e in conf.entries.items():
        if (k in SECRET_KEYS or re.search(r"(password|passwd|secret|token)$", k, re.I)) \
                and e.value not in (None, ""):
            hits.append(k)
    return hits

def check_perms(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not CONFIG.get("check_perms", True) or not conf.path.exists():
        return out
    p = conf.path
    if is_world_writable(p):
        out.append(F("MGX-110", conf, 0, conf.display + " mode " + mode_str(p)))
    elif is_group_writable(p):
        out.append(F("MGX-112", conf, 0, conf.display + " mode " + mode_str(p)))
    sec = conf_has_secrets(conf)
    if sec and is_world_readable(p):
        out.append(F("MGX-111", conf, 0, conf.display + " mode " + mode_str(p) + " holds " +
                     ", ".join(sec[:3])))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — PARSER HYGIENE
# ═══════════════════════════════════════════════════════════════

def check_hygiene(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tabs = [i for i in conf.issues if i.kind == "tab"]
    if tabs:
        out.append(F("MGX-120", conf, tabs[0].line, str(len(tabs)) + " line(s) indented with tabs"))
    for k, ln, sug in conf.unknown:
        ev = k + (" → did you mean `" + sug + "`?" if sug else "")
        sev = None
        if sug and any(s in sug for s in ("security.", "net.tls", "net.bindIp", "auth")):
            sev = "medium"
        out.append(F("MGX-121", conf, ln, ev, severity=sev))
    for k, a, b in conf.duplicates:
        out.append(F("MGX-122", conf, b, k + " defined at lines " + str(a) + " and " + str(b)))
    bad = [i for i in conf.issues if i.kind in ("garbage", "orphan-list", "flow", "nospace")]
    if bad:
        out.append(F("MGX-123", conf, bad[0].line, str(len(bad)) + " unparsed line(s), first: " +
                     bad[0].text[:60]))
    for k, allowed in _VALID_VALUES.items():
        if k in ("net.tls.mode", "net.ssl.mode", "security.authorization",
                 "security.clusterAuthMode", "operationProfiling.mode",
                 "systemLog.destination"):
            continue                    # validated in their own checks
        e = conf.get(k)
        if e is not None and e.text() and e.text().lower() not in allowed:
            out.append(F("MGX-126", conf, e.line, k + ": " + e.text()))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — SERVICE UNITS (systemd, --root aware)
# ═══════════════════════════════════════════════════════════════

_UNIT_GLOBS: List[str] = [
    "etc/systemd/system/mongod*.service", "etc/systemd/system/mongos*.service",
    "etc/systemd/system/mongodb*.service", "lib/systemd/system/mongod*.service",
    "lib/systemd/system/mongos*.service", "lib/systemd/system/mongodb*.service",
    "usr/lib/systemd/system/mongod*.service", "usr/lib/systemd/system/mongos*.service",
    "usr/lib/systemd/system/mongodb*.service",
    "etc/systemd/system/mongod*.service.d/*.conf", "etc/systemd/system/mongos*.service.d/*.conf",
]

_UNSAFE_FLAGS: List[Tuple[str, str]] = [
    (r"--bind_ip_all\b", "--bind_ip_all"),
    (r"--bind_ip[= ]+(0\.0\.0\.0|::|\*)", "--bind_ip wildcard"),
    (r"--noauth\b", "--noauth"),
    (r"--transitionToAuth\b", "--transitionToAuth"),
    (r"--tlsAllowInvalidCertificates\b|--sslAllowInvalidCertificates\b", "allow invalid certs"),
    (r"--tlsMode[= ]+(disabled|allowTLS|preferTLS)", "weak --tlsMode"),
    (r"--setParameter[= ]+enableTestCommands=(1|true)", "enableTestCommands"),
    (r"--setParameter[= ]+enableLocalhostAuthBypass=(1|true)", "localhost bypass"),
    (r"--httpinterface\b|--rest\b", "legacy HTTP / REST"),
    (r"--profile[= ]+2\b", "profile all"),
]

def parse_unit(text: str) -> Dict[str, str]:
    kv: Dict[str, str] = {}
    sect = ""
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if s.startswith("[") and s.endswith("]"):
            sect = s[1:-1]
            continue
        if "=" in s and sect == "Service":
            k, v = s.split("=", 1)
            k = k.strip()
            if k in kv and k in ("ExecStart", "Environment"):
                kv[k] = kv[k] + " " + v.strip()
            else:
                kv[k] = v.strip()
    return kv

def check_units(ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    base = ctx.root if ctx.root else Path("/")
    units: Dict[str, Dict[str, str]] = {}
    files: Dict[str, str] = {}
    for g in _UNIT_GLOBS:
        for m in sorted(glob.glob(str(base / g))):
            p = Path(m)
            try:
                kv = parse_unit(p.read_text(encoding="utf-8", errors="replace"))
            except OSError:
                continue
            name = p.name if p.suffix == ".service" else p.parent.name[:-2]
            units.setdefault(name, {}).update(kv)
            files.setdefault(name, ctx.display(p))
    for name, kv in units.items():
        user = kv.get("User", "").strip()
        disp = files.get(name, name)
        if not user or user in ("root", "0"):
            if kv.get("DynamicUser", "").lower() not in ("yes", "true", "1"):
                out.append(finding("MGX-130", file=disp,
                                   evidence=name + ": User=" + (user or "<unset → root>")))
        cmd = kv.get("ExecStart", "") + " " + kv.get("Environment", "")
        for rx, label in _UNSAFE_FLAGS:
            if re.search(rx, cmd, re.I):
                out.append(finding("MGX-131", file=disp, evidence=name + ": " + label))
        hard = [k for k in ("NoNewPrivileges", "ProtectSystem", "PrivateTmp", "ProtectHome")
                if kv.get(k, "").lower() not in ("", "no", "false", "0")]
        if len(hard) < 2:
            out.append(finding("MGX-132", file=disp,
                               evidence=name + ": present=" + (",".join(hard) or "none")))
    return out
