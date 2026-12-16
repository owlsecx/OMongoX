from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Set, Tuple
import time

from .identity_constants import __version__
from .check_helpers import auth_enabled, exposure
from .checks_auth import check_auth, check_cluster
from .checks_data_exposure import check_legacy, check_profiling, check_scripting, check_storage
from .checks_network import check_network
from .checks_system import check_audit, check_hygiene, check_perms, check_process, check_units
from .checks_tls import check_tls
from .colour_design_system import C
from .config import CONFIG
from .config_model import MongoConf
from .finding_model import SEVERITIES, _SEV_PENALTY, _SEV_RANK, sev_at_least
from .path_helpers import Ctx
from .rule_catalogue import finding
from .ui_primitives import stamp

# ═══════════════════════════════════════════════════════════════
# AUDIT ORCHESTRATION & SCORING
# ═══════════════════════════════════════════════════════════════


def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"

_GRADE_COLOR = {"A+": C.GREEN + C.BOLD, "A": C.GREEN, "B": C.GREEN, "C": C.YELLOW,
                "D": C.ORANGE, "E": C.RED, "F": C.RED + C.BOLD}

def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)

def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        # diminishing returns for repeats of the same rule
        n = per_rule.get(f["rule"], 0)
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    return {"score": score, "grade": g, "counts": counts}

def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out

def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"],
                                           f["file"], f["line"]))

_CHECKS = (check_network, check_auth, check_cluster, check_tls, check_scripting,
           check_legacy, check_profiling, check_storage, check_audit, check_process,
           check_perms, check_hygiene)

def audit_conf(path: Path, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    conf = MongoConf(path, ctx).load()
    ff: List[Dict[str, Any]] = []
    if conf.read_error:
        ff.append(finding("MGX-123", title="Configuration file unreadable",
                          evidence=conf.read_error, file=conf.display))
    else:
        for fn in _CHECKS:
            try:
                ff.extend(fn(conf))
            except Exception as e:  # never let one check kill the audit
                ff.append(finding("MGX-125", evidence=fn.__name__ + ": " + type(e).__name__ +
                                  ": " + str(e), file=conf.display))
        ff.append(finding("MGX-124", file=conf.display,
                          evidence=conf.role + ", " + conf.fmt + " format, " +
                          str(len(conf.entries)) + " option(s), exposure=" + exposure(conf) +
                          ", auth=" + ("on" if auth_enabled(conf) else "off") +
                          ", tls=" + (conf.tls_mode()[0] or "off")))
    if not CONFIG.get("show_pass", True):
        ff = [f for f in ff if f["severity"] != "pass"]
    ff = sort_findings(dedupe(ff))
    return {
        "target": conf.display, "path": str(path), "format": conf.fmt, "role": conf.role,
        "summary": conf.summary() if not conf.read_error else {},
        "findings": ff, "score": compute_score(ff),
        "elapsed": round(time.time() - t0, 3), "timestamp": stamp(utc=True) + "Z",
    }

def audit_targets(paths: List[Path], ctx: Ctx, with_units: bool = False) -> Dict[str, Any]:
    reports = []
    for p in paths:
        reports.append(audit_conf(p, ctx))
    extra: List[Dict[str, Any]] = []
    if with_units:
        extra.extend(check_units(ctx))
    if extra:
        extra = sort_findings(dedupe(extra))
        reports.append({"target": "(host service units)", "path": "", "format": "-",
                        "role": "-", "summary": {}, "findings": extra,
                        "score": compute_score(extra), "elapsed": 0.0,
                        "timestamp": stamp(utc=True) + "Z"})
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OMongoX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": str(ctx.root) if ctx.root else None, "reports": reports,
            "overall": compute_score(allf)}

def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out

def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
