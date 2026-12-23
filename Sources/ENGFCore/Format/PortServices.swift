public enum PortServices {
    private static let serviceByPort: [UInt16: String] = [
        7: "echo", 19: "chargen", 20: "ftp-data", 21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 37: "time", 43: "whois",
        53: "dns", 67: "dhcp", 68: "dhcp", 69: "tftp", 79: "finger", 80: "http", 88: "kerberos", 110: "pop3", 111: "rpcbind",
        113: "ident", 119: "nntp", 123: "ntp", 135: "msrpc", 137: "netbios-ns", 138: "netbios-dgm", 139: "netbios-ssn",
        143: "imap", 161: "snmp", 162: "snmp-trap", 179: "bgp", 389: "ldap", 427: "slp", 443: "https", 445: "smb", 464: "kpasswd",
        465: "smtps", 500: "isakmp", 514: "syslog", 515: "lpd", 520: "rip", 543: "klogin", 548: "afp", 554: "rtsp",
        587: "submission", 593: "http-rpc", 631: "ipp", 636: "ldaps", 646: "ldp", 853: "dns-over-tls", 873: "rsync",
        989: "ftps-data", 990: "ftps", 993: "imaps", 995: "pop3s", 1080: "socks", 1194: "openvpn", 1433: "mssql",
        1521: "oracle", 1701: "l2tp", 1723: "pptp", 1812: "radius", 1813: "radius-acct", 1883: "mqtt", 2049: "nfs",
        2082: "cpanel", 2181: "zookeeper", 2375: "docker", 2376: "docker-tls", 3000: "dev-server", 3128: "squid",
        3306: "mysql", 3389: "rdp", 3478: "stun", 3689: "daap", 4500: "ipsec-nat-t", 4789: "vxlan", 5004: "rtp",
        5060: "sip", 5061: "sips", 5222: "xmpp", 5223: "apns", 5228: "fcm", 5353: "mdns", 5355: "llmnr",
        5432: "postgres", 5672: "amqp", 5900: "vnc", 5938: "teamviewer", 6379: "redis", 6443: "kubernetes-api",
        6667: "irc", 6697: "ircs", 7000: "afs", 8000: "http-alt", 8008: "http-alt", 8080: "http-alt", 8081: "http-alt",
        8443: "https-alt", 8883: "mqtts", 9000: "http-alt", 9090: "prometheus", 9200: "elasticsearch", 9418: "git",
        11211: "memcached", 27017: "mongodb", 33434: "traceroute", 51820: "wireguard", 62078: "iphone-sync",
    ]

    public static func name(for port: UInt16) -> String? { serviceByPort[port] }

    public static func ports(named name: String) -> [UInt16] {
        let wanted = name.lowercased()
        return serviceByPort.filter { $0.value == wanted }.keys.sorted()
    }

    public static var catalog: [(name: String, ports: [UInt16])] {
        Dictionary(grouping: serviceByPort, by: \.value).map { (name: $0.key, ports: $0.value.map(\.key).sorted()) }.sorted { $0.name < $1.name }
    }

    public static func display(_ port: UInt16) -> String {
        guard let service = name(for: port) else { return String(port) }
        return "\(port) (\(service))"
    }

    public static func display(_ port: UInt16, transport: String) -> String {
        name(for: port).map { "\($0) (\(port) \(transport))" } ?? "\(port) \(transport)"
    }

    public static func list(_ connections: [Connection]) -> String {
        Set(connections.map { Used(port: $0.servicePort, transport: $0.endpoint.transport.title) })
            .sorted { ($0.port, $0.transport) < ($1.port, $1.transport) }
            .map { display($0.port, transport: $0.transport) }.joined(separator: ", ")
    }

    private struct Used: Hashable { var port: UInt16, transport: String }
}
