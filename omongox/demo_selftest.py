from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List, Tuple
import base64
import json
import os
import shutil
import tempfile

from .identity_constants import __version__
from .audit_scoring import audit_conf, compute_score
from .config import CONFIG
from .exports import EXPORTERS
from .path_helpers import Ctx
from .rendering import render_report
from .rule_catalogue import RULES
from .ui_primitives import err, info, ok, print_header, section, stamp

# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════


_DEMO_WEAK = """# OMongoX demo — deliberately insecure mongod.conf
systemLog:
  verbosity: 3
  quiet: true
storage:
  dbPath: /tmp/mongo-data
  journal:
    enabled: false
net:
  port: 27017
  bindIp: 0.0.0.0
  ipv6: true
  wireObjectCheck: false
  http:
    enabled: true
    RESTInterfaceEnabled: true
  tls:
    mode: disabled
security:
  authorization: disabled
  authorisation: enabled          # typo — silently ignored by a naive reader
  javascriptEnabled: true
  encryptionCipherMode: AES256-CBC
  ldap:
    bind:
      queryPassword: {{__exec: "/usr/local/bin/get-ldap-pw", type: "string"}}
replication:
  replSetName: rs0
operationProfiling:
  mode: all
  slowOpThresholdMs: 0
setParameter:
  enableTestCommands: 1
  enableLocalhostAuthBypass: true
  authenticationMechanisms: SCRAM-SHA-1,SCRAM-SHA-256
"""

_DEMO_LEGACY = """# OMongoX demo — legacy INI mongodb.conf (2.x era)
dbpath = /var/lib/mongodb
logpath = /var/log/mongodb/mongodb.log
logappend = true
bind_ip = 0.0.0.0
port = 27017
noauth = true
httpinterface = true
rest = true
jsonp = true
replSet = legacy0
keyFile = {d}/keyfile
sslMode = allowSSL
sslPEMKeyFile = {d}/server.pem
sslPEMKeyPassword = hunter2
sslAllowInvalidCertificates = true
storageEngine = mmapv1
"""

_DEMO_HARD = """# OMongoX demo — hardened mongod.conf (requireTLS + auth)
systemLog:
  destination: file
  path: "/var/log/mongodb/mongod.log"
  logAppend: true
storage:
  dbPath: /var/lib/mongodb
  journal:
    enabled: true
processManagement:
  pidFilePath: /run/mongodb/mongod.pid
net:
  port: 27417
  bindIp: 127.0.0.1,10.0.0.12
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/server.pem
    CAFile: /etc/mongodb/ca.pem
    disabledProtocols: TLS1_0,TLS1_1
security:
  authorization: enabled
  keyFile: /etc/mongodb/keyfile
  clusterAuthMode: keyFile
  javascriptEnabled: false
  redactClientLogData: true
  enableEncryption: true
  encryptionKeyFile: /etc/mongodb/master.key
setParameter:
  enableLocalhostAuthBypass: false
  authenticationMechanisms: SCRAM-SHA-256
replication:
  replSetName: rs0
operationProfiling:
  mode: slowOp
  slowOpThresholdMs: 100
auditLog:
  destination: file
  format: JSON
  path: /var/log/mongodb/audit.json
"""

_DEMO_EXPECT_WEAK: List[Tuple[str, str]] = [
    ("MGX-002", "bindIp 0.0.0.0"),
    ("MGX-005", "default port 27017"),
    ("MGX-006", "exposed without authentication"),
    ("MGX-007", "ipv6 + wildcard"),
    ("MGX-010", "wireObjectCheck false"),
    ("MGX-020", "authorization disabled"),
    ("MGX-022", "localhost auth bypass"),
    ("MGX-023", "SCRAM-SHA-1 allowed"),
    ("MGX-030", "replica set without keyFile / x509"),
    ("MGX-040", "TLS disabled"),
    ("MGX-050", "server-side JavaScript"),
    ("MGX-060", "legacy HTTP interface"),
    ("MGX-061", "legacy REST interface"),
    ("MGX-070", "profiler mode all"),
    ("MGX-071", "slowOpThresholdMs 0"),
    ("MGX-073", "verbose logging"),
    ("MGX-080", "encryption at rest expected but off"),
    ("MGX-083", "dbPath in /tmp"),
    ("MGX-085", "journal disabled"),
    ("MGX-090", "no audit log"),
    ("MGX-093", "quiet logging"),
    ("MGX-100", "enableTestCommands"),
    ("MGX-101", "__exec expansion"),
    ("MGX-121", "typo `authorisation`"),
]

_DEMO_EXPECT_LEGACY: List[Tuple[str, str]] = [
    ("MGX-002", "bind_ip 0.0.0.0"),
    ("MGX-006", "exposed without authentication"),
    ("MGX-021", "noauth = true"),
    ("MGX-026", "plaintext PEM key password"),
    ("MGX-033", "world-readable keyFile"),
    ("MGX-034", "weak keyFile"),
    ("MGX-041", "allowSSL (optional TLS)"),
    ("MGX-043", "invalid certificates accepted"),
    ("MGX-046", "certificateKeyFile world-readable"),
    ("MGX-060", "httpinterface"),
    ("MGX-061", "rest"),
    ("MGX-062", "jsonp"),
    ("MGX-063", "legacy INI format"),
    ("MGX-064", "mmapv1"),
    ("MGX-065", "deprecated ssl option names"),
]

_DEMO_EXPECT_HARD_PASS: List[str] = ["MGX-200", "MGX-201", "MGX-202", "MGX-203", "MGX-204",
                                     "MGX-205", "MGX-206"]

_PEM_DEMO = (
    "-----BEGIN " + "CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"
    + "-----BEGIN " + "PRIVATE KEY-----\nDEMO\n-----END PRIVATE KEY-----\n"
)

def _verify(label: str, rep: Dict[str, Any], expect: List[Tuple[str, str]],
            missed: List[str]) -> None:
    got = {f["rule"] for f in rep["findings"]}
    section(label)
    for rid, why in expect:
        if rid in got:
            ok(rid + "  detected — " + why)
        else:
            err(rid + "  MISSED   — " + why)
            missed.append(label + ":" + rid)

def run_demo(verbose: bool = True) -> int:
    import base64
    tmp = Path(tempfile.mkdtemp(prefix="omongox-demo-"))
    rc = 0
    saved = {k: CONFIG[k] for k in ("check_perms", "show_pass", "expect_audit",
                                    "expect_encryption", "flag_default_port")}
    CONFIG.update({"check_perms": True, "show_pass": True, "expect_audit": True,
                   "expect_encryption": False, "flag_default_port": True})
    try:
        os.chmod(tmp, 0o700)
        # ── weak YAML ──
        weak = tmp / "mongod.conf"
        weak.write_text(_DEMO_WEAK.format(), encoding="utf-8")
        os.chmod(weak, 0o644)
        # ── legacy INI ──
        ld = tmp / "legacy"
        ld.mkdir()
        (ld / "keyfile").write_text("abc123\n", encoding="utf-8")
        os.chmod(ld / "keyfile", 0o644)
        (ld / "server.pem").write_text(_PEM_DEMO, encoding="utf-8")
        os.chmod(ld / "server.pem", 0o644)
        legacy = ld / "mongodb.conf"
        legacy.write_text(_DEMO_LEGACY.format(d=str(ld)), encoding="utf-8")
        os.chmod(legacy, 0o640)
        # ── hardened (laid out as an offline --root tree) ──
        hr = tmp / "hardroot"
        etc = hr / "etc" / "mongodb"
        data = hr / "var" / "lib" / "mongodb"
        logs = hr / "var" / "log" / "mongodb"
        for d in (etc, data, logs):
            d.mkdir(parents=True)
        os.chmod(data, 0o700)
        (etc / "server.pem").write_text(_PEM_DEMO, encoding="utf-8")
        os.chmod(etc / "server.pem", 0o600)
        (etc / "ca.pem").write_text(("-----BEGIN " + "CERTIFICATE-----\nDEMO\n-----END CERTIFICATE-----\n"),
                                    encoding="utf-8")
        os.chmod(etc / "ca.pem", 0o644)
        (etc / "keyfile").write_text(base64.b64encode(os.urandom(756)).decode() + "\n",
                                     encoding="utf-8")
        os.chmod(etc / "keyfile", 0o400)
        (etc / "master.key").write_text(base64.b64encode(os.urandom(32)).decode() + "\n",
                                        encoding="utf-8")
        os.chmod(etc / "master.key", 0o600)
        for n in ("mongod.log", "audit.json"):
            (logs / n).write_text("", encoding="utf-8")
            os.chmod(logs / n, 0o640)
        hard = hr / "etc" / "mongod.conf"
        hard.write_text(_DEMO_HARD, encoding="utf-8")
        os.chmod(hard, 0o640)

        ctx = Ctx(None)
        rw = audit_conf(weak, ctx)
        rl = audit_conf(legacy, ctx)
        rh = audit_conf(hard, Ctx(str(hr)))
        if verbose:
            for r in (rw, rl, rh):
                render_report(r, verbose=False)
        print_header("Self-test verdict")
        missed: List[str] = []
        _verify("weak mongod.conf (YAML)", rw, _DEMO_EXPECT_WEAK, missed)
        _verify("legacy mongodb.conf (INI)", rl, _DEMO_EXPECT_LEGACY, missed)
        section("hardened mongod.conf (requireTLS + auth)")
        got_h = {f["rule"] for f in rh["findings"]}
        for rid in _DEMO_EXPECT_HARD_PASS:
            if rid in got_h:
                ok(rid + "  pass control recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  pass control NOT recognised — " + RULES[rid]["title"])
                missed.append("hard:" + rid)
        bad = [f for f in rh["findings"] if f["severity"] in ("critical", "high")]
        if bad:
            for f in bad:
                err("hardened config false positive: " + f["rule"] + " " + f["title"] +
                    " (" + f["evidence"] + ")")
            missed.append("hardened-fp")
        else:
            ok("hardened config: no high/critical findings (grade " + rh["score"]["grade"] +
               ", score " + str(rh["score"]["score"]) + ")")
        for rid in ("MGX-002", "MGX-020", "MGX-040", "MGX-006"):
            if rid in got_h:
                err(rid + " wrongly raised on hardened config")
                missed.append("hard-fp:" + rid)
        for label, r in (("weak", rw), ("legacy", rl)):
            if r["score"]["grade"] not in ("E", "F"):
                err(label + " config graded " + r["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + label)
        section("exporters")
        for fmt, (fn, _ext) in EXPORTERS.items():
            try:
                txt = fn({"tool": "OMongoX", "version": __version__, "generated": stamp(True),
                          "root": None, "reports": [rw, rl, rh],
                          "overall": compute_score(rw["findings"] + rl["findings"] +
                                                   rh["findings"])})
                if fmt in ("json", "sarif"):
                    json.loads(txt)
                ok("export " + fmt.upper() + " ok (" + str(len(txt)) + " bytes)")
            except Exception as e:
                err("export " + fmt + " failed: " + str(e))
                missed.append("export-" + fmt)
        print()
        if missed:
            err("Self-test FAILED: " + ", ".join(missed))
            rc = 3
        else:
            ok("Self-test passed — all expected detections present.")
    finally:
        CONFIG.update(saved)
        shutil.rmtree(tmp, ignore_errors=True)
        info("Temporary demo files removed: " + str(tmp))
    return rc
