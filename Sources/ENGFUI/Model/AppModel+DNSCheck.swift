import Darwin
import Foundation
import ENGFCore

extension AppModel {
    public func checkDNSBypass() async {
        guard settings.dnsProtectionEnabled, dnsProxyState == .active else { dnsBypassed = false; return }
        let name = DNSCheck.name(token: UUID().uuidString.lowercased())
        guard let reached = await askSystemResolver(name) else { return }
        if settings.dnsProtectionEnabled, dnsProxyState == .active { dnsBypassed = !reached }
    }

    nonisolated static func systemResolverReachesProxy(_ name: String) async -> Bool? {
        await Task.detached(priority: .utility) { () -> Bool? in
            var hints = addrinfo()
            hints.ai_family = AF_INET
            hints.ai_socktype = SOCK_STREAM
            var list: UnsafeMutablePointer<addrinfo>?
            let status = getaddrinfo(name, nil, &hints, &list)
            defer { if let list { freeaddrinfo(list) } }
            guard status == 0 else { return isOnline() ? false : nil }
            var entry = list
            while let current = entry {
                var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(current.pointee.ai_addr, current.pointee.ai_addrlen, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0,
                   String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self) == DNSCheck.address {
                    return true
                }
                entry = current.pointee.ai_next
            }
            return false
        }.value
    }

    private nonisolated static func isOnline() -> Bool {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { return false }
        defer { freeifaddrs(first) }
        var entry = first
        while let current = entry {
            let flags = Int32(current.pointee.ifa_flags)
            if flags & IFF_UP != 0, flags & IFF_LOOPBACK == 0, let address = current.pointee.ifa_addr,
               address.pointee.sa_family == sa_family_t(AF_INET) {
                let first = address.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_addr.s_addr & 0xffff }
                if first != 0xfea9 { return true }
            }
            entry = current.pointee.ifa_next
        }
        return false
    }
}
