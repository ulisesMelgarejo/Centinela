"""Mapa puerto → servicio y detección de puertos TLS (heurística estándar)."""

PORT_SERVICE = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 79: "finger",
    80: "http", 81: "http", 88: "kerberos", 106: "pop3pw", 110: "pop3",
    111: "rpcbind", 113: "ident", 119: "nntp", 135: "msrpc", 139: "netbios-ssn",
    143: "imap", 161: "snmp", 389: "ldap", 443: "https", 445: "microsoft-ds",
    465: "smtps", 512: "exec", 513: "login", 514: "shell", 515: "printer",
    543: "klogin", 548: "afp", 554: "rtsp", 587: "submission", 623: "asf-rmcp",
    631: "ipp", 636: "ldaps", 873: "rsync", 990: "ftps", 993: "imaps",
    995: "pop3s", 1080: "socks", 1099: "java-rmi", 1194: "openvpn",
    1433: "ms-sql", 1521: "oracle", 1524: "ingreslock", 1723: "pptp",
    1883: "mqtt", 2049: "nfs", 2121: "ftp", 2181: "zookeeper", 2375: "docker",
    2376: "docker-tls", 2379: "etcd", 3000: "http", 3128: "squid",
    3268: "ldap", 3269: "ldaps", 3306: "mysql", 3389: "ms-wbt",
    3632: "distccd", 3690: "svn", 4443: "https", 4567: "http", 5000: "http",
    5001: "http", 5060: "sip", 5061: "sips", 5222: "xmpp", 5353: "mdns",
    5432: "postgresql", 5601: "http", 5672: "amqp", 5900: "vnc", 5901: "vnc",
    5984: "couchdb", 5985: "winrm", 6000: "x11", 6379: "redis", 6443: "https",
    6667: "irc", 7000: "http", 7001: "weblogic", 8000: "http", 8008: "http",
    8009: "ajp13", 8010: "http", 8025: "smtp", 8080: "http", 8081: "http",
    8083: "http", 8088: "http", 8443: "https", 8888: "http", 9000: "http",
    9001: "http", 9042: "cassandra", 9080: "http", 9090: "http", 9091: "http",
    9100: "printer", 9200: "elasticsearch", 9300: "elasticsearch", 9999: "http",
    10000: "http", 10050: "zabbix", 10051: "zabbix", 11211: "memcache",
    15672: "http", 27017: "mongodb", 28017: "http", 50000: "http", 50070: "http",
}

TLS_PORTS = {443, 465, 636, 993, 995, 2376, 3269, 4443, 5061, 6443, 8443}


def guess_service(port: int) -> tuple[str, bool]:
    """Devuelve (nombre_de_servicio, es_tls) según el puerto; 'unknown' si no consta."""
    service = PORT_SERVICE.get(port, "unknown")
    return service, port in TLS_PORTS
