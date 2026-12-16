from __future__ import annotations

from typing import Any, Dict, List

from .check_helpers import F, auth_enabled, exposure
from .config import CONFIG
from .knowledge_base import _IPV4_RE, _LOOPBACK_RE, _PRIVATE_RE, _WILDCARD_BINDS

# ═══════════════════════════════════════════════════════════════
# CHECKS — NETWORK EXPOSURE
# ═══════════════════════════════════════════════════════════════


def check_network(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    binds = conf.bind_ips()
    bia = conf.bval("net.bindIpAll")
    exp = exposure(conf)
    if bia:
        out.append(F("MGX-003", conf, conf.line("net.bindIpAll"), "bindIpAll: true"))
    if not binds and not bia:
        out.append(F("MGX-001", conf, 0, "no net.bindIp / net.bindIpAll"))
    for b in binds:
        bb = b.strip("[]")
        if bb in _WILDCARD_BINDS or b in _WILDCARD_BINDS:
            out.append(F("MGX-002", conf, conf.line("net.bindIp"), "bindIp " + b))
        elif not (_LOOPBACK_RE.match(bb) or _PRIVATE_RE.match(bb) or bb.startswith("/")) and \
                (_IPV4_RE.match(bb) or ":" in bb):
            out.append(F("MGX-004", conf, conf.line("net.bindIp"), "bindIp " + b))
    if exp in ("loopback", "private") and not bia:
        out.append(F("MGX-201", conf, conf.line("net.bindIp"), ", ".join(binds)))
    port = conf.sval("net.port", "27017").strip() or "27017"
    if CONFIG.get("flag_default_port", True) and port in ("27017", "27018", "27019") \
            and exp != "loopback":
        out.append(F("MGX-005", conf, conf.line("net.port"), "port " + port +
                     ("" if conf.has("net.port") else " (implicit default)")))
    if exp in ("wildcard", "public", "private", "default") and not auth_enabled(conf):
        if exp == "default":
            out.append(F("MGX-006", conf, conf.line("security.authorization"),
                         "no explicit bindIp and authorization disabled", severity="high",
                         title="Implicit binding without authentication"))
        else:
            out.append(F("MGX-006", conf, conf.line("net.bindIp", "net.bindIpAll"),
                         "bind=" + (", ".join(binds) or "all") + " authorization=" +
                         (conf.sval("security.authorization") or "unset")))
    if conf.bval("net.ipv6") and exp == "wildcard":
        out.append(F("MGX-007", conf, conf.line("net.ipv6"), "ipv6: true + wildcard bind"))
    fp = conf.sval("net.unixDomainSocket.filePermissions").strip()
    if fp and conf.bval("net.unixDomainSocket.enabled") is not False:
        try:
            m = int(fp, 8)
            if m & 0o077:
                out.append(F("MGX-008", conf, conf.line("net.unixDomainSocket.filePermissions"),
                             "filePermissions " + fp,
                             severity="high" if m & 0o007 else "medium"))
        except ValueError:
            out.append(F("MGX-126", conf, conf.line("net.unixDomainSocket.filePermissions"),
                         "filePermissions " + fp + " is not octal"))
    if conf.bval("net.wireObjectCheck") is False:
        out.append(F("MGX-010", conf, conf.line("net.wireObjectCheck"), "wireObjectCheck: false"))
    return out
