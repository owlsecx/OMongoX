from __future__ import annotations

from typing import Any, Dict, List

from .knowledge_base import _IPV4_RE, _LOOPBACK_RE, _PRIVATE_RE, _WILDCARD_BINDS
from .rule_catalogue import finding

# ═══════════════════════════════════════════════════════════════
# CHECK HELPERS
# ═══════════════════════════════════════════════════════════════


def F(rule: str, conf: "MongoConf", line: int = 0, evidence: str = "", **kw: Any) -> Dict[str, Any]:
    return finding(rule, evidence=evidence, file=conf.display, line=line, **kw)

def bind_class(binds: List[str]) -> str:
    """wildcard | public | private | loopback | none"""
    if not binds:
        return "none"
    cls = "loopback"
    for b in binds:
        bb = b.strip("[]")
        if bb in _WILDCARD_BINDS or b in _WILDCARD_BINDS:
            return "wildcard"
        if _LOOPBACK_RE.match(bb) or bb.startswith("/"):
            continue
        if _PRIVATE_RE.match(bb):
            if cls == "loopback":
                cls = "private"
            continue
        if _IPV4_RE.match(bb) or ":" in bb:
            cls = "public"
        else:
            # hostname — cannot resolve offline; treat as private-ish but note
            if cls == "loopback":
                cls = "private"
    return cls

def exposure(conf: "MongoConf") -> str:
    if conf.bval("net.bindIpAll"):
        return "wildcard"
    b = conf.bind_ips()
    if not b:
        return "default"
    return bind_class(b)

def is_exposed(conf: "MongoConf") -> bool:
    return exposure(conf) in ("wildcard", "public", "private")

def auth_enabled(conf: "MongoConf") -> bool:
    v = conf.sval("security.authorization").strip().lower()
    if v == "enabled":
        return True
    if conf.has("security.keyFile") and v != "disabled":
        return True                     # keyFile implies authorization
    if conf.sval("security.clusterAuthMode").lower() in ("x509", "keyfile") and v != "disabled":
        return True
    return False
