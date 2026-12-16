from __future__ import annotations

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATE
# ═══════════════════════════════════════════════════════════════


HARDENED_TEMPLATE = """# ── OMongoX hardened baseline (MongoDB 6.0+ / 7.0 / 8.0) ──
systemLog:
  destination: file
  path: /var/log/mongodb/mongod.log
  logAppend: true
  verbosity: 0
storage:
  dbPath: /var/lib/mongodb
  journal:
    enabled: true
processManagement:
  pidFilePath: /run/mongodb/mongod.pid
  timeZoneInfo: /usr/share/zoneinfo
net:
  port: 27417                       # non-default (CIS 6.1)
  bindIp: 127.0.0.1,10.0.0.12       # loopback + one private interface
  maxIncomingConnections: 2000
  tls:
    mode: requireTLS
    certificateKeyFile: /etc/mongodb/tls/server.pem    # chmod 600, owner mongodb
    CAFile: /etc/mongodb/tls/ca.pem
    disabledProtocols: TLS1_0,TLS1_1
security:
  authorization: enabled
  keyFile: /etc/mongodb/keyfile       # openssl rand -base64 756; chmod 400
  clusterAuthMode: keyFile            # or x509
  javascriptEnabled: false
  redactClientLogData: true           # Enterprise
  enableEncryption: true              # Enterprise / Percona
  kmip:
    serverName: kmip.internal.example
    port: 5696
    clientCertificateFile: /etc/mongodb/tls/kmip-client.pem
    serverCAFile: /etc/mongodb/tls/kmip-ca.pem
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
  filter: '{ atype: { $in: [ "authenticate", "createUser", "dropUser", "grantRolesToUser", "dropDatabase", "shutdown" ] } }'
# systemd: User=mongodb Group=mongodb NoNewPrivileges=yes ProtectSystem=full PrivateTmp=yes
"""
