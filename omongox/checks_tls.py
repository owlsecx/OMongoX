from __future__ import annotations

from typing import Any, Dict, List

from .check_helpers import F, exposure, is_exposed
from .config import CONFIG
from .knowledge_base import _TRUE, _VALID_VALUES
from .path_helpers import file_mode, mode_str

# ═══════════════════════════════════════════════════════════════
# CHECKS — TLS
# ═══════════════════════════════════════════════════════════════


def _check_keyfile_perm(conf: "MongoConf", key: str, rule_missing: str, rule_perm: str,
                        what: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    e = conf.get(key)
    if e is None or not e.text() or e.text().startswith("__"):
        return out
    rp = conf.ctx.real(e.text(), conf.path.parent)
    if not rp.exists():
        out.append(F(rule_missing, conf, e.line, what + " " + e.text()))
        return out
    if not CONFIG.get("check_perms", True) or rule_perm == "":
        return out
    m = file_mode(rp)
    if m is None:
        return out
    if m & 0o004:
        out.append(F(rule_perm, conf, e.line, what + " " + e.text() + " mode " + mode_str(rp) +
                     " (world-readable)"))
    elif m & 0o040:
        out.append(F(rule_perm, conf, e.line, what + " " + e.text() + " mode " + mode_str(rp) +
                     " (group-readable)", severity="medium"))
    if m & 0o022:
        out.append(F(rule_perm, conf, e.line, what + " " + e.text() + " mode " + mode_str(rp) +
                     " (writable by group/other)", severity="high",
                     title=what + " writable by group/other"))
    return out

def check_tls(conf: "MongoConf") -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    mode, mline = conf.tls_mode()
    if conf.has("net.ssl.mode") or any(k.startswith("net.ssl.") for k in conf.entries):
        ks = [k for k in conf.order if k.startswith("net.ssl.")]
        out.append(F("MGX-065", conf, conf.line(*ks) if ks else 0,
                     ", ".join(k.split(".", 2)[2] for k in ks[:5])))
    if mode and mode not in _VALID_VALUES["net.tls.mode"]:
        out.append(F("MGX-126", conf, mline, "tls mode: " + mode))
    if not mode or mode == "disabled":
        sev = "high" if is_exposed(conf) or exposure(conf) == "default" else "low"
        out.append(F("MGX-040", conf, mline, "mode: " + (mode or "unset (default disabled)"),
                     severity=sev))
        return out
    if mode in ("allowtls", "prefertls"):
        out.append(F("MGX-041", conf, mline, "mode: " + mode))
    if mode == "requiretls":
        out.append(F("MGX-202", conf, mline, "mode: requireTLS"))
    if not conf.tls("certificateKeyFile") and not conf.tls("certificateSelector"):
        out.append(F("MGX-047", conf, mline, "TLS enabled but no certificateKeyFile / selector"))
    for leaf, what in (("certificateKeyFile", "certificateKeyFile"),
                       ("clusterFile", "clusterFile")):
        e = conf.tls(leaf)
        if e is not None:
            out.extend(_check_keyfile_perm(conf, e.key, "MGX-047", "MGX-046", what))
    for leaf in ("CAFile", "clusterCAFile", "CRLFile"):
        e = conf.tls(leaf)
        if e is not None:
            out.extend(_check_keyfile_perm(conf, e.key, "MGX-047", "", leaf))
    if mode == "requiretls" and not conf.tls("CAFile") and not conf.tls("certificateSelector"):
        out.append(F("MGX-048", conf, mline, "requireTLS without CAFile"))
    for leaf, rid in (("allowInvalidCertificates", "MGX-043"),
                      ("allowInvalidHostnames", "MGX-044"),
                      ("allowConnectionsWithoutCertificates", "MGX-042")):
        e = conf.tls(leaf)
        if e is not None and (e.value is True or str(e.value).strip().lower() in _TRUE):
            out.append(F(rid, conf, e.line, leaf + ": true"))
    dp = conf.tls("disabledProtocols")
    if dp is None:
        out.append(F("MGX-045", conf, mline, "disabledProtocols unset (TLS1_0 disabled by "
                     "default only on 4.0+ when TLS1_1+ available)", severity="low"))
    else:
        val = dp.text().replace(" ", "")
        parts = {p.upper() for p in val.split(",") if p}
        if "NONE" in parts or not {"TLS1_0", "TLS1_1"} <= parts:
            missing = sorted({"TLS1_0", "TLS1_1"} - parts) if "NONE" not in parts else \
                ["TLS1_0", "TLS1_1"]
            out.append(F("MGX-045", conf, dp.line, "disabledProtocols: " + dp.text() +
                         " (still allows " + ",".join(missing) + ")"))
    return out
