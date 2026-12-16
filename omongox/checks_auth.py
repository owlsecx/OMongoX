from __future__ import annotations

from typing import Any, Dict, List
import re

from .check_helpers import F, auth_enabled, is_exposed
from .config import CONFIG
from .knowledge_base import SECRET_KEYS, _TRUE, _VALID_VALUES
from .path_helpers import file_mode, mode_str
from .secret_masking import keyfile_weakness, mask_secret

# ═══════════════════════════════════════════════════════════════
# CHECKS — AUTHENTICATION + CLUSTER / REPLICA-SET INTERNAL AUTH
# ═══════════════════════════════════════════════════════════════


def check_auth(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    av = conf.sval("security.authorization").strip()
    if conf.has("__legacy.noauth"):
        out.append(F("MGX-021", conf, conf.line("__legacy.noauth"), "noauth = true"))
    if auth_enabled(conf):
        ev = "authorization: " + (av or "implied by keyFile / clusterAuthMode")
        out.append(F("MGX-200", conf, conf.line("security.authorization"), ev))
    else:
        if av and av.lower() not in ("enabled", "disabled"):
            out.append(F("MGX-126", conf, conf.line("security.authorization"),
                         "authorization: " + av + " (expected enabled|disabled)"))
        if conf.role in ("mongos",):
            # mongos inherits authorization from keyFile / cluster config
            if not conf.has("security.keyFile") and \
                    conf.sval("security.clusterAuthMode").lower() != "x509":
                out.append(F("MGX-020", conf, 0,
                             "mongos without keyFile / x509 — authorization not enforced"))
        else:
            out.append(F("MGX-020", conf, conf.line("security.authorization"),
                         "authorization: " + (av or "unset (default disabled)")))
    if conf.bval("security.transitionToAuth"):
        out.append(F("MGX-024", conf, conf.line("security.transitionToAuth"),
                     "transitionToAuth: true"))
    bp = conf.setparam("enableLocalhostAuthBypass")
    if bp is not None:
        bv = str(bp.value).strip().lower()
        if bv in _TRUE:
            out.append(F("MGX-022", conf, bp.line, "enableLocalhostAuthBypass: " + bp.text()))
    elif auth_enabled(conf) and is_exposed(conf):
        out.append(F("MGX-022", conf, 0, "enableLocalhostAuthBypass not disabled (default true)",
                     severity="low"))
    am = conf.setparam("authenticationMechanisms")
    if am is not None:
        mechs = [m.strip().upper() for m in re.split(r"[,\s]+", am.text()) if m.strip()]
        weak = [m for m in mechs if m in ("SCRAM-SHA-1", "MONGODB-CR", "PLAIN")]
        if "PLAIN" in weak and conf.tls_mode()[0] == "requiretls":
            weak.remove("PLAIN")
        if weak:
            out.append(F("MGX-023", conf, am.line, "authenticationMechanisms " + ",".join(weak),
                         severity="high" if "MONGODB-CR" in weak else None))
    for pn, floor in (("scramIterationCount", 10000), ("scramSHA256IterationCount", 15000)):
        e = conf.setparam(pn)
        if e is not None:
            try:
                n = int(str(e.value).strip())
                if n < floor:
                    out.append(F("MGX-027", conf, e.line, pn + " " + str(n) + " < " + str(floor)))
            except ValueError:
                out.append(F("MGX-126", conf, e.line, pn + " " + e.text()))
    ts = conf.sval("security.ldap.transportSecurity").strip().lower()
    if conf.has("security.ldap.servers"):
        if ts == "none":
            out.append(F("MGX-025", conf, conf.line("security.ldap.transportSecurity"),
                         "ldap.transportSecurity: none"))
        servers = conf.sval("security.ldap.servers")
        if re.search(r"ldap://", servers, re.I) and ts != "tls":
            out.append(F("MGX-025", conf, conf.line("security.ldap.servers"),
                         "ldap:// server URL " + servers))
    for k in sorted(SECRET_KEYS):
        e = conf.get(k)
        if e is not None and e.value not in (None, "") and not str(e.value).startswith("__"):
            out.append(F("MGX-026", conf, e.line, k + ": " + mask_secret(e.text())))
    for k, e in conf.entries.items():
        if re.search(r"(password|passwd|secret|token)$", k, re.I) and k not in SECRET_KEYS \
                and e.value not in (None, "") and "__exec" not in k and "__rest" not in k:
            out.append(F("MGX-026", conf, e.line, k + ": " + mask_secret(e.text())))
    return out

# ═══════════════════════════════════════════════════════════════
# CHECKS — CLUSTER / REPLICA-SET INTERNAL AUTH
# ═══════════════════════════════════════════════════════════════

def check_cluster(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    clustered = conf.has("replication.replSetName") or conf.has("sharding.clusterRole") or \
        conf.has("sharding.configDB")
    cam = conf.sval("security.clusterAuthMode").strip().lower()
    kf = conf.sval("security.keyFile").strip()
    if clustered:
        if not kf and cam not in ("x509", "sendx509"):
            ev = "replSetName=" + (conf.sval("replication.replSetName") or "-") + \
                 " clusterRole=" + (conf.sval("sharding.clusterRole") or "-")
            if conf.has("sharding.configDB"):
                ev += " configDB=" + conf.sval("sharding.configDB")
            out.append(F("MGX-030", conf, conf.line("replication.replSetName", "sharding.clusterRole",
                                                   "sharding.configDB"), ev))
        else:
            out.append(F("MGX-204", conf, conf.line("security.keyFile", "security.clusterAuthMode"),
                         "keyFile" if kf else "clusterAuthMode " + cam))
    if cam in ("sendkeyfile", "sendx509"):
        out.append(F("MGX-031", conf, conf.line("security.clusterAuthMode"),
                     "clusterAuthMode: " + conf.sval("security.clusterAuthMode")))
    elif cam and cam not in _VALID_VALUES["security.clusterAuthMode"]:
        out.append(F("MGX-126", conf, conf.line("security.clusterAuthMode"),
                     "clusterAuthMode: " + cam))
    if cam in ("x509", "sendx509") and conf.tls_mode()[0] != "requiretls":
        out.append(F("MGX-035", conf, conf.line("security.clusterAuthMode"),
                     "clusterAuthMode " + cam + ", tls mode " + (conf.tls_mode()[0] or "unset")))
    if kf and not kf.startswith("__"):
        rp = conf.ctx.real(kf, conf.path.parent)
        ln = conf.line("security.keyFile")
        if not rp.exists():
            out.append(F("MGX-032", conf, ln, "keyFile " + kf))
        elif CONFIG.get("check_perms", True):
            m = file_mode(rp)
            if m is not None and m & 0o077:
                out.append(F("MGX-033", conf, ln, "keyFile " + kf + " mode " + mode_str(rp),
                             severity="high" if m & 0o004 else "medium",
                             title=("keyFile is world-readable" if m & 0o004 else
                                    "keyFile is group-accessible")))
            try:
                if rp.is_file() and rp.stat().st_size < 65536:
                    why = keyfile_weakness(rp.read_text(encoding="utf-8", errors="replace"))
                    if why:
                        out.append(F("MGX-034", conf, ln, "keyFile " + kf + ": " + why))
            except OSError:
                pass
    return out
