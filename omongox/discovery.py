from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Set, Tuple
import glob
import os
import re

from .config import CONFIG

# ═══════════════════════════════════════════════════════════════
# DISCOVERY  (--root / --scan)
# ═══════════════════════════════════════════════════════════════


_CONF_GLOBS: List[str] = [
    "etc/mongod.conf", "etc/mongos.conf", "etc/mongodb.conf", "etc/mongod*.conf",
    "etc/mongodb/*.conf", "etc/mongodb/*.yaml", "etc/mongodb/*.yml", "etc/mongod/*.conf",
    "etc/mongo/*.conf", "etc/mongo/*.yaml",
    "usr/local/etc/mongod.conf", "usr/local/etc/mongos.conf", "usr/local/etc/mongodb/*.conf",
    "opt/homebrew/etc/mongod.conf",
    "opt/*/mongod.conf", "opt/*/etc/mongod.conf", "opt/mongodb*/*.conf", "opt/mongodb*/conf/*.conf",
    "opt/bitnami/mongodb/conf/*.conf", "srv/*/mongod.conf", "data/mongod.conf",
    "data/configdb/*.conf", "var/lib/mongodb/*.conf",
]

_NAME_RE = re.compile(r"^(mongod|mongos|mongodb|mongo)([-_.][\w.-]*)?\.(conf|cfg|yaml|yml)$", re.I)
_WALK_DIRS: Tuple[str, ...] = ("etc", "opt", "srv", "usr/local/etc", "data", "home", "root")
_SKIP_DIRS: Set[str] = {"proc", "sys", "dev", "run", "node_modules", ".git", "__pycache__",
                        "site-packages", "dist-packages", "share", "doc", "man", "journal",
                        "diagnostic.data"}
_SIGNATURE_RE = re.compile(r"^\s*(net|security|storage|systemLog|replication|sharding|"
                           r"processManagement|operationProfiling|setParameter|auditLog)\s*:",
                           re.M)
_INI_SIGNATURE_RE = re.compile(r"^\s*(bind_ip|dbpath|logpath|replSet|keyFile|auth|noauth|"
                               r"sslMode|fork|logappend)\s*=", re.M | re.I)

def looks_like_mongo_conf(p: Path) -> bool:
    try:
        if p.stat().st_size > 2 * 1024 * 1024:
            return False
        with open(p, "r", encoding="utf-8", errors="replace") as f:
            head = f.read(65536)
    except OSError:
        return False
    hits = len(_SIGNATURE_RE.findall(head)) + len(_INI_SIGNATURE_RE.findall(head))
    if hits >= 2:
        return True
    return hits >= 1 and _NAME_RE.match(p.name) is not None

def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    limit = limit or int(CONFIG.get("max_files", 400))
    max_depth = int(CONFIG.get("max_depth", 8))
    seen: Set[str] = set()
    found: List[Path] = []

    def add(p: Path) -> None:
        try:
            k = str(p.resolve())
        except OSError:
            k = str(p)
        if k in seen or not p.is_file():
            return
        seen.add(k)
        if looks_like_mongo_conf(p):
            found.append(p)

    for g in _CONF_GLOBS:
        for m in sorted(glob.glob(str(root / g))):
            add(Path(m))
            if len(found) >= limit:
                return found
    for sub in _WALK_DIRS:
        top = root / sub
        if not top.is_dir():
            continue
        base_depth = len(top.parts)
        for dirpath, dirnames, filenames in os.walk(top, followlinks=False):
            if len(Path(dirpath).parts) - base_depth >= max_depth:
                dirnames[:] = []
            dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
            for fn in sorted(filenames):
                if _NAME_RE.match(fn):
                    add(Path(dirpath) / fn)
                    if len(found) >= limit:
                        return found
    return found
