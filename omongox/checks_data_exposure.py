from __future__ import annotations

from typing import Any, Dict, List, Tuple

from .check_helpers import F, is_exposed
from .checks_tls import _check_keyfile_perm
from .config import CONFIG
from .knowledge_base import _TEMP_DIRS, _VALID_VALUES
from .path_helpers import file_mode, mode_str

# ═══════════════════════════════════════════════════════════════
# CHECKS — SERVER-SIDE JS / LEGACY / PROFILING / STORAGE
# ═══════════════════════════════════════════════════════════════


def check_scripting(conf: "MongoConf") -> List[Dict[str, Any]]:
    js = conf.bval("security.javascriptEnabled")
    ln = conf.line("security.javascriptEnabled")
    if js is False:
        return [F("MGX-203", conf, ln, "javascriptEnabled: false")]
    if conf.role == "mongos" and js is None:
        return [F("MGX-050", conf, 0, "javascriptEnabled unset on mongos (default true)",
                  severity="low")]
    if js is True:
        return [F("MGX-050", conf, ln, "javascriptEnabled: true (explicit)")]
    return [F("MGX-050", conf, 0, "javascriptEnabled unset (default true)", severity="low"
              if not is_exposed(conf) else "medium")]

# ═══════════════════════════════════════════════════════════════
# CHECKS — LEGACY INTERFACES
# ═══════════════════════════════════════════════════════════════

def check_legacy(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if conf.bval("net.http.enabled"):
        out.append(F("MGX-060", conf, conf.line("net.http.enabled"),
                     "http.enabled: true (port " + conf.sval("net.http.port",
                     str((conf.ival("net.port") or 27017) + 1000)) + ")"))
    if conf.bval("net.http.RESTInterfaceEnabled"):
        out.append(F("MGX-061", conf, conf.line("net.http.RESTInterfaceEnabled"),
                     "RESTInterfaceEnabled: true"))
    if conf.bval("net.http.JSONPEnabled"):
        out.append(F("MGX-062", conf, conf.line("net.http.JSONPEnabled"), "JSONPEnabled: true"))
    if conf.fmt == "ini":
        out.append(F("MGX-063", conf, 0, "key = value format"))
    eng = conf.sval("storage.engine").strip().lower()
    if eng == "mmapv1" or any(k.startswith("storage.mmapv1.") for k in conf.entries):
        out.append(F("MGX-064", conf, conf.line("storage.engine"), "storage.engine: mmapv1"))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — PROFILING & LOG DATA EXPOSURE
# ═══════════════════════════════════════════════════════════════

def check_profiling(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    mode = conf.sval("operationProfiling.mode").strip()
    if mode and mode.lower() not in _VALID_VALUES["operationProfiling.mode"]:
        out.append(F("MGX-126", conf, conf.line("operationProfiling.mode"),
                     "operationProfiling.mode: " + mode))
    if mode.lower() == "all":
        out.append(F("MGX-070", conf, conf.line("operationProfiling.mode"),
                     "operationProfiling.mode: all"))
    th = conf.ival("operationProfiling.slowOpThresholdMs")
    if th is not None and th <= 0:
        out.append(F("MGX-071", conf, conf.line("operationProfiling.slowOpThresholdMs"),
                     "slowOpThresholdMs: " + str(th)))
    if conf.bval("security.redactClientLogData") is not True:
        sev = "low" if (CONFIG.get("expect_encryption") or conf.has("security.enableEncryption")
                        or conf.has("auditLog.destination")) else "info"
        out.append(F("MGX-072", conf, conf.line("security.redactClientLogData"),
                     "redactClientLogData " + (conf.sval("security.redactClientLogData") or "unset"),
                     severity=sev))
    vb = conf.ival("systemLog.verbosity")
    if vb is not None and vb >= 2:
        out.append(F("MGX-073", conf, conf.line("systemLog.verbosity"),
                     "systemLog.verbosity: " + str(vb)))
    for k, e in conf.entries.items():
        if k.startswith("systemLog.component.") and k.endswith(".verbosity"):
            try:
                if int(str(e.value)) >= 3:
                    out.append(F("MGX-073", conf, e.line, k + ": " + e.text()))
            except ValueError:
                pass
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — STORAGE & ENCRYPTION AT REST
# ═══════════════════════════════════════════════════════════════

def _norm_dir(d: str) -> str:
    d = d.strip()
    while len(d) > 1 and d.endswith("/"):
        d = d[:-1]
    return d

def encryption_expected(conf: "MongoConf") -> Tuple[bool, str]:
    if CONFIG.get("expect_encryption"):
        return True, "expect_encryption setting"
    for k, why in (("security.kmip.serverName", "KMIP configured"),
                   ("security.encryptionKeyFile", "encryption key file referenced"),
                   ("security.encryptionCipherMode", "cipher mode configured"),
                   ("auditLog.destination", "Enterprise audit log in use"),
                   ("security.ldap.servers", "Enterprise LDAP in use"),
                   ("security.redactClientLogData", "Enterprise redaction in use")):
        if conf.has(k):
            return True, why
    return False, ""

def check_storage(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    eng = (conf.sval("storage.engine") or "wiredTiger").strip().lower()
    enc = conf.bval("security.enableEncryption")
    exp, why = encryption_expected(conf)
    if enc:
        out.append(F("MGX-205", conf, conf.line("security.enableEncryption"),
                     "enableEncryption: true"))
        if conf.has("security.encryptionKeyFile") and not conf.has("security.kmip.serverName"):
            out.append(F("MGX-082", conf, conf.line("security.encryptionKeyFile"),
                         "encryptionKeyFile " + conf.sval("security.encryptionKeyFile")))
        if not conf.has("security.encryptionKeyFile") and not conf.has("security.kmip.serverName"):
            out.append(F("MGX-126", conf, conf.line("security.enableEncryption"),
                         "enableEncryption without encryptionKeyFile or kmip"))
    elif eng in ("wiredtiger", ""):
        if exp:
            out.append(F("MGX-080", conf, conf.line("security.enableEncryption"),
                         "enableEncryption " + (conf.sval("security.enableEncryption") or "unset") +
                         " — expected because " + why))
        else:
            out.append(F("MGX-080", conf, conf.line("security.enableEncryption"),
                         "enableEncryption unset (Community builds rely on volume encryption)",
                         severity="info"))
    out.extend(_check_keyfile_perm(conf, "security.encryptionKeyFile", "MGX-047", "MGX-081",
                                   "encryptionKeyFile"))
    db = conf.sval("storage.dbPath").strip()
    if db and not db.startswith("__"):
        nd = _norm_dir(db)
        ln = conf.line("storage.dbPath")
        if any(nd == t or nd.startswith(t + "/") for t in _TEMP_DIRS):
            out.append(F("MGX-083", conf, ln, "dbPath " + db))
        rp = conf.ctx.real(db, conf.path.parent)
        if rp.is_dir() and CONFIG.get("check_perms", True):
            m = file_mode(rp)
            if m is not None and m & 0o002 and not any(nd == t for t in _TEMP_DIRS):
                out.append(F("MGX-083", conf, ln, "dbPath " + db + " mode " + mode_str(rp) +
                             " (world-writable)"))
            elif m is not None and m & 0o005:
                out.append(F("MGX-084", conf, ln, "dbPath " + db + " mode " + mode_str(rp)))
    if conf.bval("storage.journal.enabled") is False:
        out.append(F("MGX-085", conf, conf.line("storage.journal.enabled"),
                     "journal.enabled: false"))
    return out
