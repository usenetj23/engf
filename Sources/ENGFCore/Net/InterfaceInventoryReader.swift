import Foundation
import Darwin
import SystemConfiguration

extension InterfaceInventory {
    public static func read() -> [InterfaceInfo] {
        let primary = dynamicValue("State:/Network/Global/IPv4")?["PrimaryInterface"] as? String
        return build(raw: rawInterfaces(), hardware: hardwarePorts(), services: activeServices(), primary: primary)
    }

    static func rawInterfaces() -> [RawInterface] {
        var head: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&head) == 0, let first = head else { return [] }
        defer { freeifaddrs(head) }
        var byName: [String: RawInterface] = [:]
        var order: [String] = []
        for pointer in sequence(first: first, next: { $0.pointee.ifa_next }) {
            let entry = pointer.pointee
            let name = String(cString: entry.ifa_name)
            let flags = Int32(bitPattern: entry.ifa_flags)
            if byName[name] == nil {
                order.append(name)
                byName[name] = RawInterface(name: name, isUp: flags & IFF_UP != 0, isRunning: flags & IFF_RUNNING != 0,
                                            isLoopback: flags & IFF_LOOPBACK != 0, isPointToPoint: flags & IFF_POINTOPOINT != 0)
            }
            guard let address = entry.ifa_addr else { continue }
            switch Int32(address.pointee.sa_family) {
            case AF_INET:
                if let text = numeric(address), let prefix = entry.ifa_netmask.flatMap({ prefixLength($0, family: AF_INET) }) {
                    byName[name]?.ipv4.append("\(text)/\(prefix)")
                }
            case AF_INET6:
                guard let text = numeric(address), !text.lowercased().hasPrefix("fe80") else { continue }
                let prefix = entry.ifa_netmask.flatMap { prefixLength($0, family: AF_INET6) }
                byName[name]?.ipv6.append(prefix.map { "\(text)/\($0)" } ?? text)
            case AF_LINK:
                if let mac = linkAddress(address) { byName[name]?.macAddress = mac }
                if let data = entry.ifa_data?.assumingMemoryBound(to: if_data.self) { byName[name]?.mtu = Int(data.pointee.ifi_mtu) }
            default: break
            }
        }
        return order.compactMap { byName[$0] }
    }

    private static func numeric(_ address: UnsafeMutablePointer<sockaddr>) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let length = socklen_t(address.pointee.sa_len)
        guard getnameinfo(address, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        let text = String(decoding: host.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
        return text.split(separator: "%").first.map(String.init)
    }

    private static func prefixLength(_ mask: UnsafeMutablePointer<sockaddr>, family: Int32) -> Int? {
        let raw = UnsafeRawPointer(mask)
        let length = Int(mask.pointee.sa_len)
        let (offset, size) = family == AF_INET6 ? (MemoryLayout<sockaddr_in6>.offset(of: \.sin6_addr)!, 16)
                                                : (MemoryLayout<sockaddr_in>.offset(of: \.sin_addr)!, 4)
        let available = max(0, min(size, length - offset))
        let bytes = (0..<size).map { $0 < available ? raw.load(fromByteOffset: offset + $0, as: UInt8.self) : 0 }
        return InterfaceResolver.prefixLength(ofMask: bytes)
    }

    static let maskedAddress = "02:00:00:00:00:00"

    private static func linkAddress(_ address: UnsafeMutablePointer<sockaddr>) -> String? {
        address.withMemoryRebound(to: sockaddr_dl.self, capacity: 1) { link -> String? in
            let dl = link.pointee
            guard dl.sdl_alen == 6 else { return nil }
            let start = MemoryLayout<sockaddr_dl>.offset(of: \.sdl_data)! + Int(dl.sdl_nlen)
            guard start + 6 <= Int(dl.sdl_len) else { return nil }
            let raw = UnsafeRawPointer(link)
            let mac = (0..<6).map { String(format: "%02x", raw.load(fromByteOffset: start + $0, as: UInt8.self)) }.joined(separator: ":")
            return mac == maskedAddress ? nil : mac
        }
    }

    static func hardwarePorts() -> [String: Hardware] {
        guard let all = SCNetworkInterfaceCopyAll() as? [SCNetworkInterface] else { return [:] }
        var found: [String: Hardware] = [:]
        for interface in all {
            guard let name = SCNetworkInterfaceGetBSDName(interface) as String?,
                  let type = SCNetworkInterfaceGetInterfaceType(interface) as String? else { continue }
            let port = SCNetworkInterfaceGetLocalizedDisplayName(interface) as String? ?? name
            let read = (SCNetworkInterfaceGetHardwareAddressString(interface) as String?).flatMap(OuiPrefix.canonicalMAC)?.lowercased()
            let mac = read == maskedAddress ? nil : read
            found[name] = Hardware(port: port, type: type, macAddress: mac)
        }
        return found
    }

    static func activeServices() -> [Service] {
        guard let store = SCDynamicStoreCreate(nil, "eNGF" as CFString, nil, nil),
              let keys = SCDynamicStoreCopyKeyList(store, "State:/Network/Service/[^/]+/IPv[46]" as CFString) as? [String] else { return [] }
        let preferences = SCPreferencesCreate(nil, "eNGF" as CFString, nil)
        var seen = Set<String>()
        var found: [Service] = []
        for key in keys.sorted() {
            let parts = key.split(separator: "/")
            guard parts.count >= 4, let state = SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any],
                  let interfaceName = state["InterfaceName"] as? String else { continue }
            let serviceID = String(parts[3])
            guard seen.insert(serviceID + interfaceName).inserted else { continue }
            let dns = SCDynamicStoreCopyValue(store, "State:/Network/Service/\(serviceID)/DNS" as CFString) as? [String: Any]
            let router = (state["Router"] as? String).flatMap { $0 == "fe80::" ? nil : $0 }
            var service = Service(interfaceName: interfaceName, router: router,
                                  dnsServers: dns?["ServerAddresses"] as? [String] ?? [])
            if let preferences, let configured = SCNetworkServiceCopy(preferences, serviceID as CFString) {
                service.name = SCNetworkServiceGetName(configured) as String?
                if let interface = SCNetworkServiceGetInterface(configured) {
                    service.type = SCNetworkInterfaceGetInterfaceType(interface) as String?
                    service.subType = SCNetworkInterfaceGetInterface(interface).flatMap { SCNetworkInterfaceGetInterfaceType($0) as String? }
                }
            }
            if let index = found.firstIndex(where: { $0.interfaceName == interfaceName }) {
                if found[index].router == nil { found[index].router = service.router }
                continue
            }
            found.append(service)
        }
        return found
    }

    private static func dynamicValue(_ key: String) -> [String: Any]? {
        guard let store = SCDynamicStoreCreate(nil, "eNGF" as CFString, nil, nil) else { return nil }
        return SCDynamicStoreCopyValue(store, key as CFString) as? [String: Any]
    }
}
