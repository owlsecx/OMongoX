from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple
import re

from .knowledge_base import _FALSE, _INI_MAP, _TRUE
from .yaml_parser import Entry, ParseIssue, unquote

# ═══════════════════════════════════════════════════════════════
# LEGACY INI PARSER  (`key = value`)
# ═══════════════════════════════════════════════════════════════


def _ini_bool(v: str) -> Optional[bool]:
    lv = v.strip().lower()
    if lv == "":
        return True                      # bare flag = enabled
    if lv in _TRUE:
        return True
    if lv in _FALSE:
        return False
    return None

class IniLegacy:
    """Parser for the pre-2.6 mongod configuration format."""

    def __init__(self, text: str) -> None:
        self.text = text
        self.entries: Dict[str, Entry] = {}
        self.order: List[str] = []
        self.issues: List[ParseIssue] = []
        self.duplicates: List[Tuple[str, int, int]] = []
        self.unknown: List[Tuple[str, int]] = []
        self.raw_keys: Dict[str, int] = {}

    def _put(self, key: str, value: Any, line: int, raw: str) -> None:
        if key in self.entries:
            self.duplicates.append((key, self.entries[key].line, line))
        else:
            self.order.append(key)
        self.entries[key] = Entry(key, value, line, raw)

    def parse(self) -> "IniLegacy":
        for idx, raw in enumerate(self.text.splitlines(), 1):
            s = raw.strip()
            if not s or s.startswith("#") or s.startswith(";"):
                continue
            if s.startswith("[") and s.endswith("]"):
                continue
            if "=" in s:
                k, _, v = s.partition("=")
            else:
                k, v = s, ""
            k = k.strip()
            v = re.sub(r"\s+#.*$", "", v).strip()
            v, _q = unquote(v)
            lk = k.lower()
            self.raw_keys[lk] = idx
            m = _INI_MAP.get(lk)
            if not m:
                if re.match(r"^v{1,5}$", lk):
                    self._put("systemLog.verbosity", str(len(lk)), idx, raw)
                    continue
                self.unknown.append((k, idx))
                continue
            dk, kind = m
            if kind == "str":
                self._put(dk, v, idx, raw)
            elif kind == "bool":
                b = _ini_bool(v)
                self._put(dk, b if b is not None else v, idx, raw)
            elif kind == "notbool":
                b = _ini_bool(v)
                self._put(dk, (not b) if b is not None else v, idx, raw)
            elif kind == "authbool":
                b = _ini_bool(v)
                self._put(dk, "enabled" if b else "disabled", idx, raw)
            elif kind == "noauth":
                b = _ini_bool(v)
                self._put(dk, "disabled" if b else "enabled", idx, raw)
                if b:
                    self._put("__legacy.noauth", True, idx, raw)
            elif kind == "syslog":
                if _ini_bool(v):
                    self._put(dk, "syslog", idx, raw)
            elif kind == "verbose":
                self._put(dk, "1" if _ini_bool(v) else "0", idx, raw)
            elif kind == "profile":
                self._put(dk, {"0": "off", "1": "slowOp", "2": "all"}.get(v, v), idx, raw)
            elif kind in ("configsvr", "shardsvr"):
                if _ini_bool(v):
                    self._put(dk, kind, idx, raw)
            elif kind == "setparam":
                pk, _, pv = v.partition("=")
                if pk.strip():
                    self._put("setParameter." + pk.strip(), pv.strip(), idx, raw)
        return self

def looks_like_ini(text: str) -> bool:
    yaml_hits = ini_hits = 0
    for raw in text.splitlines():
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        if re.match(r"^[A-Za-z_][\w.]*\s*=", s) and ": " not in s.split("=", 1)[0]:
            ini_hits += 1
        elif re.match(r"^[A-Za-z_\"'][^=]*:(\s|$)", s) or s.startswith("- "):
            yaml_hits += 1
    return ini_hits > yaml_hits
