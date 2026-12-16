from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
import difflib
import re

from .ini_parser import IniLegacy, looks_like_ini
from .knowledge_base import KNOWN_KEYS, _FALSE, _FREEFORM_PREFIXES, _INI_MAP, _TRUE
from .path_helpers import Ctx
from .yaml_parser import Entry, ParseIssue, YamlSubset

# ═══════════════════════════════════════════════════════════════
# MONGO CONFIG MODEL
# ═══════════════════════════════════════════════════════════════


class MongoConf:
    """Effective view of one mongod / mongos configuration file."""

    def __init__(self, path: Path, ctx: Ctx) -> None:
        self.path = path
        self.ctx = ctx
        self.display = ctx.display(path)
        self.text = ""
        self.fmt = "yaml"
        self.entries: Dict[str, Entry] = {}
        self.order: List[str] = []
        self.issues: List[ParseIssue] = []
        self.duplicates: List[Tuple[str, int, int]] = []
        self.unknown: List[Tuple[str, int, str]] = []
        self.read_error: Optional[str] = None
        self.role = "mongod"

    # -- loading ---------------------------------------------------
    def load(self) -> "MongoConf":
        try:
            data = self.path.read_bytes()
        except OSError as e:
            self.read_error = type(e).__name__ + ": " + str(e)
            return self
        if data.startswith(b"\xef\xbb\xbf"):
            data = data[3:]
        self.text = data.decode("utf-8", errors="replace")
        if looks_like_ini(self.text):
            p = IniLegacy(self.text).parse()
            self.fmt = "ini"
            self.entries, self.order = p.entries, p.order
            self.issues, self.duplicates = p.issues, p.duplicates
            for k, ln in p.unknown:
                self.unknown.append((k, ln, suggest_ini(k)))
        else:
            y = YamlSubset(self.text).parse()
            self.entries, self.order = y.entries, y.order
            self.issues, self.duplicates = y.issues, y.duplicates
            self._find_unknown()
        self.role = self._detect_role()
        return self

    def _find_unknown(self) -> None:
        tops = {k.split(".")[0] for k in KNOWN_KEYS}
        for k in self.order:
            e = self.entries[k]
            base = re.sub(r"\[\d+\].*$", "", k)
            if base.endswith(("__exec", "__rest", ".type", ".trim", ".digest", ".digest_key")):
                continue
            if "__exec" in base or "__rest" in base:
                continue
            if base in KNOWN_KEYS or any(base.startswith(p) for p in _FREEFORM_PREFIXES):
                continue
            top = base.split(".")[0]
            if top not in tops:
                sug = difflib.get_close_matches(top, sorted(tops), n=1, cutoff=0.7)
                self.unknown.append((base, e.line, (sug[0] + base[len(top):]) if sug else ""))
                continue
            sug = difflib.get_close_matches(base, sorted(KNOWN_KEYS), n=1, cutoff=0.75)
            self.unknown.append((base, e.line, sug[0] if sug else ""))

    def _detect_role(self) -> str:
        n = self.path.name.lower()
        if self.has("sharding.configDB") or "mongos" in n:
            return "mongos"
        cr = self.sval("sharding.clusterRole").lower()
        if cr == "configsvr":
            return "configsvr"
        if cr == "shardsvr":
            return "shardsvr"
        if self.has("replication.replSetName"):
            return "replset"
        return "mongod"

    # -- accessors -------------------------------------------------
    def has(self, key: str) -> bool:
        return key in self.entries

    def get(self, key: str) -> Optional[Entry]:
        return self.entries.get(key)

    def first(self, *keys: str) -> Optional[Entry]:
        for k in keys:
            if k in self.entries:
                return self.entries[k]
        return None

    def sval(self, key: str, default: str = "") -> str:
        e = self.entries.get(key)
        if e is None or e.value is None:
            return default
        return e.text()

    def bval(self, *keys: str) -> Optional[bool]:
        e = self.first(*keys)
        if e is None:
            return None
        v = e.value
        if isinstance(v, bool):
            return v
        lv = str(v).strip().lower()
        if lv in _TRUE:
            return True
        if lv in _FALSE:
            return False
        return None

    def ival(self, key: str) -> Optional[int]:
        e = self.entries.get(key)
        if e is None:
            return None
        try:
            return int(str(e.value).strip(), 0) if str(e.value).strip().startswith("0x") \
                else int(float(str(e.value).strip()))
        except (TypeError, ValueError):
            return None

    def line(self, *keys: str) -> int:
        e = self.first(*keys)
        return e.line if e else 0

    def setparam(self, name: str) -> Optional[Entry]:
        ln = name.lower()
        for k, e in self.entries.items():
            if k.lower() == "setparameter." + ln:
                return e
        return None

    def setparams(self) -> Dict[str, Entry]:
        out: Dict[str, Entry] = {}
        for k, e in self.entries.items():
            if k.startswith("setParameter."):
                out[k.split(".", 1)[1]] = e
        return out

    def tls(self, leaf: str) -> Optional[Entry]:
        """Return net.tls.<leaf>, falling back to the legacy net.ssl.<alias>."""
        alias = {"certificateKeyFile": "PEMKeyFile",
                 "certificateKeyFilePassword": "PEMKeyPassword",
                 "clusterPassword": "clusterPassword"}.get(leaf, leaf)
        return self.first("net.tls." + leaf, "net.ssl." + alias)

    def tls_mode(self) -> Tuple[str, int]:
        e = self.tls("mode")
        if e is None or e.value is None:
            return "", 0
        m = str(e.value).strip().lower().replace("ssl", "tls")
        return m, e.line

    def bind_ips(self) -> List[str]:
        e = self.get("net.bindIp")
        if e is None or e.value is None:
            return []
        vals = e.value if isinstance(e.value, list) else [e.value]
        out: List[str] = []
        for v in vals:
            for p in re.split(r"[,\s]+", str(v)):
                p = p.strip().strip("'\"")
                if p:
                    out.append(p)
        return out

    def expansions(self) -> List[Tuple[str, str, str, int]]:
        out = []
        for k, e in self.entries.items():
            leaf = k.rsplit(".", 1)[-1]
            if leaf in ("__exec", "__rest"):
                out.append((k.rsplit(".", 1)[0], leaf, e.text(), e.line))
        return out

    def summary(self) -> Dict[str, Any]:
        mode, _ = self.tls_mode()
        return {
            "format": self.fmt, "role": self.role,
            "bind": self.bind_ips() or (["<all>"] if self.bval("net.bindIpAll") else []),
            "port": self.sval("net.port", "27017"),
            "authorization": self.sval("security.authorization", "disabled (default)"),
            "keyfile": self.sval("security.keyFile", "-"),
            "cluster_auth": self.sval("security.clusterAuthMode", "-"),
            "tls_mode": mode or "disabled (default)",
            "javascript": self.sval("security.javascriptEnabled", "true (default)"),
            "replset": self.sval("replication.replSetName", "-"),
            "dbpath": self.sval("storage.dbPath", "-"),
            "engine": self.sval("storage.engine", "wiredTiger (default)"),
            "encryption": self.sval("security.enableEncryption", "false (default)"),
            "profiling": self.sval("operationProfiling.mode", "off (default)"),
            "audit": self.sval("auditLog.destination", "-"),
            "options": len(self.entries),
        }

def suggest_ini(k: str) -> str:
    sug = difflib.get_close_matches(k.lower(), sorted(_INI_MAP), n=1, cutoff=0.75)
    return sug[0] if sug else ""
