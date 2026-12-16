from __future__ import annotations

from typing import Dict, Set, Tuple
import re

# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════


# Dotted option names understood by mongod / mongos 4.4 – 8.x (YAML form).
KNOWN_KEYS: Set[str] = set("""
systemLog.verbosity systemLog.quiet systemLog.traceAllExceptions systemLog.syslogFacility
systemLog.path systemLog.logAppend systemLog.logRotate systemLog.destination
systemLog.timeStampFormat systemLog.component
processManagement.fork processManagement.pidFilePath processManagement.timeZoneInfo
cloud.monitoring.free.state cloud.monitoring.free.tags
net.port net.bindIp net.bindIpAll net.maxIncomingConnections net.wireObjectCheck net.ipv6
net.unixDomainSocket.enabled net.unixDomainSocket.pathPrefix
net.unixDomainSocket.filePermissions
net.tls.mode net.tls.certificateKeyFile net.tls.certificateKeyFilePassword
net.tls.certificateSelector net.tls.clusterCertificateSelector net.tls.clusterFile
net.tls.clusterPassword net.tls.clusterCAFile net.tls.CAFile net.tls.CRLFile
net.tls.allowConnectionsWithoutCertificates net.tls.allowInvalidCertificates
net.tls.allowInvalidHostnames net.tls.disabledProtocols net.tls.FIPSMode
net.tls.logVersions net.tls.clusterAuthX509.attributes net.tls.clusterAuthX509.extensionValue
net.ssl.mode net.ssl.PEMKeyFile net.ssl.PEMKeyPassword net.ssl.certificateSelector
net.ssl.clusterCertificateSelector net.ssl.clusterFile net.ssl.clusterPassword
net.ssl.CAFile net.ssl.clusterCAFile net.ssl.CRLFile
net.ssl.allowConnectionsWithoutCertificates net.ssl.allowInvalidCertificates
net.ssl.allowInvalidHostnames net.ssl.disabledProtocols net.ssl.FIPSMode
net.compression.compressors net.serviceExecutor
net.http.enabled net.http.port net.http.JSONPEnabled net.http.RESTInterfaceEnabled
security.keyFile security.clusterAuthMode security.authorization security.transitionToAuth
security.javascriptEnabled security.redactClientLogData security.clusterIpSourceAllowlist
security.clusterIpSourceWhitelist security.sasl.hostName security.sasl.serviceName
security.sasl.saslauthdSocketPath security.enableEncryption security.encryptionCipherMode
security.encryptionKeyFile security.kmip.keyIdentifier security.kmip.rotateMasterKey
security.kmip.serverName security.kmip.port security.kmip.clientCertificateFile
security.kmip.clientCertificatePassword security.kmip.clientCertificateSelector
security.kmip.serverCAFile security.kmip.connectRetries security.kmip.connectTimeoutMS
security.kmip.activateKeys security.kmip.keyStatePollingSeconds security.kmip.useLegacyProtocol
security.ldap.servers security.ldap.bind.method security.ldap.bind.saslMechanisms
security.ldap.bind.queryUser security.ldap.bind.queryPassword
security.ldap.bind.useOSDefaults security.ldap.transportSecurity
security.ldap.timeoutMS security.ldap.retryCount security.ldap.userToDNMapping
security.ldap.authz.queryTemplate security.ldap.validateLDAPServerConfig
setParameter
storage.dbPath storage.journal.enabled storage.journal.commitIntervalMs
storage.directoryPerDB storage.syncPeriodSecs storage.engine storage.oplogMinRetentionHours
storage.wiredTiger.engineConfig.cacheSizeGB storage.wiredTiger.engineConfig.journalCompressor
storage.wiredTiger.engineConfig.directoryForIndexes storage.wiredTiger.engineConfig.maxCacheOverflowFileSizeGB
storage.wiredTiger.engineConfig.zstdCompressionLevel
storage.wiredTiger.collectionConfig.blockCompressor storage.wiredTiger.indexConfig.prefixCompression
storage.inMemory.engineConfig.inMemorySizeGB storage.mmapv1.smallFiles storage.mmapv1.preallocDataFiles
operationProfiling.mode operationProfiling.slowOpThresholdMs operationProfiling.slowOpSampleRate
operationProfiling.filter
replication.oplogSizeMB replication.replSetName replication.enableMajorityReadConcern
replication.localPingThresholdMs
sharding.clusterRole sharding.archiveMovedChunks sharding.configDB
auditLog.destination auditLog.format auditLog.path auditLog.filter auditLog.schema
auditLog.runtimeConfiguration auditLog.compressionMode auditLog.localAuditKeyFile
auditLog.auditEncryptionKeyIdentifier
snmp.disabled snmp.subagent snmp.master
""".split())

_FREEFORM_PREFIXES: Tuple[str, ...] = (
    "setParameter.", "systemLog.component.", "auditLog.filter", "operationProfiling.filter",
    "security.ldap.userToDNMapping", "cloud.", "storage.wiredTiger.", "net.compression.",
)

# Sections that carry obviously secret material.
SECRET_KEYS: Set[str] = {
    "security.ldap.bind.queryPassword", "net.tls.certificateKeyFilePassword",
    "net.tls.clusterPassword", "net.ssl.PEMKeyPassword", "net.ssl.clusterPassword",
    "security.kmip.clientCertificatePassword",
}

# Legacy INI (pre-2.6 / still accepted by some builds) → (dotted key, value transform)
_INI_TABLE = """
    bind_ip net.bindIp str   bind_ip_all net.bindIpAll bool
    port net.port str   ipv6 net.ipv6 bool
    maxconns net.maxIncomingConnections str   objcheck net.wireObjectCheck bool
    noobjcheck net.wireObjectCheck notbool   nounixsocket net.unixDomainSocket.enabled notbool
    unixsocketprefix net.unixDomainSocket.pathPrefix str   filepermissions net.unixDomainSocket.filePermissions str
    auth security.authorization authbool   noauth security.authorization noauth
    keyfile security.keyFile str   clusterauthmode security.clusterAuthMode str
    transitiontoauth security.transitionToAuth bool   noscripting security.javascriptEnabled notbool
    redactclientlogdata security.redactClientLogData bool   enableencryption security.enableEncryption bool
    encryptionkeyfile security.encryptionKeyFile str   sslmode net.ssl.mode str
    tlsmode net.tls.mode str   sslpemkeyfile net.ssl.PEMKeyFile str
    tlscertificatekeyfile net.tls.certificateKeyFile str   sslpemkeypassword net.ssl.PEMKeyPassword str
    tlscertificatekeyfilepassword net.tls.certificateKeyFilePassword str   sslcafile net.ssl.CAFile str
    tlscafile net.tls.CAFile str   sslallowinvalidcertificates net.ssl.allowInvalidCertificates bool
    tlsallowinvalidcertificates net.tls.allowInvalidCertificates bool   sslallowinvalidhostnames net.ssl.allowInvalidHostnames bool
    tlsallowinvalidhostnames net.tls.allowInvalidHostnames bool   sslallowconnectionswithoutcertificates net.ssl.allowConnectionsWithoutCertificates bool
    ssldisabledprotocols net.ssl.disabledProtocols str   tlsdisabledprotocols net.tls.disabledProtocols str
    sslfipsmode net.ssl.FIPSMode bool   httpinterface net.http.enabled bool
    nohttpinterface net.http.enabled notbool   rest net.http.RESTInterfaceEnabled bool
    jsonp net.http.JSONPEnabled bool   dbpath storage.dbPath str
    storageengine storage.engine str   journal storage.journal.enabled bool
    nojournal storage.journal.enabled notbool   directoryperdb storage.directoryPerDB bool
    logpath systemLog.path str   logappend systemLog.logAppend bool
    syslog systemLog.destination syslog   quiet systemLog.quiet bool
    verbose systemLog.verbosity verbose   fork processManagement.fork bool
    pidfilepath processManagement.pidFilePath str   profile operationProfiling.mode profile
    slowms operationProfiling.slowOpThresholdMs str   replset replication.replSetName str
    oplogsize replication.oplogSizeMB str   configsvr sharding.clusterRole configsvr
    shardsvr sharding.clusterRole shardsvr   configdb sharding.configDB str
    auditdestination auditLog.destination str   auditformat auditLog.format str
    auditpath auditLog.path str   auditfilter auditLog.filter str
    setparameter setParameter setparam
"""
_INI_MAP: Dict[str, Tuple[str, str]] = {}
for _row in _INI_TABLE.strip().splitlines():
    _t = _row.split()
    for _i in range(0, len(_t), 3):
        _INI_MAP[_t[_i]] = (_t[_i + 1], _t[_i + 2])

_TRUE  = {"true", "yes", "on", "1", "enabled", "y"}
_FALSE = {"false", "no", "off", "0", "disabled", "n"}

_WILDCARD_BINDS: Set[str] = {"0.0.0.0", "::", "*", "0:0:0:0:0:0:0:0", "[::]", "::0"}
_LOOPBACK_RE = re.compile(r"^(127\.\d+\.\d+\.\d+|::1|localhost|0:0:0:0:0:0:0:1)$", re.I)
_PRIVATE_RE = re.compile(r"^(10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(1[6-9]|2\d|3[01])\.\d+\.\d+"
                         r"|169\.254\.\d+\.\d+|100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+"
                         r"|f[cd][0-9a-f]{2}:.*|fe80:.*)$", re.I)
_IPV4_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_TEMP_DIRS: Tuple[str, ...] = ("/tmp", "/var/tmp", "/dev/shm", "/run/shm")

_DANGEROUS_PARAMS: Dict[str, Tuple[str, str]] = {
    "enabletestcommands":              ("MGX-100", "internal test commands"),
    "enablelocalhostauthbypass":       ("MGX-022", "localhost auth bypass"),
    "redactencryptedfields":           ("MGX-104", "encrypted fields not redacted"),
    "allowrolesfromx509certificates":  ("MGX-104", "roles taken from client certificates"),
    "tlswithholdclientcertificate":    ("MGX-104", "client cert withheld from peers"),
    "disablenontlsconnectionlogging":  ("MGX-104", "plaintext connection logging suppressed"),
    "suppressnotlsconnectionwarning":  ("MGX-104", "plaintext warning suppressed"),
}

_VALID_VALUES: Dict[str, Set[str]] = {
    "net.tls.mode": {"disabled", "allowtls", "prefertls", "requiretls"},
    "net.ssl.mode": {"disabled", "allowssl", "preferssl", "requiressl"},
    "security.authorization": {"enabled", "disabled"},
    "security.clusterAuthMode": {"keyfile", "sendkeyfile", "sendx509", "x509"},
    "operationProfiling.mode": {"off", "slowop", "all"},
    "systemLog.destination": {"file", "syslog"},
    "storage.engine": {"wiredtiger", "inmemory", "mmapv1", "ephemeralfortest"},
    "sharding.clusterRole": {"configsvr", "shardsvr"},
    "security.ldap.transportSecurity": {"tls", "none"},
    "auditLog.destination": {"file", "syslog", "console"},
}
