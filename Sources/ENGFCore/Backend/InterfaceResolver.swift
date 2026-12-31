import CoreWLAN
import Darwin
import ENGFRust
import Foundation

public final class InterfaceResolver: @unchecked Sendable {
    private struct Interfaces {
        var owners: [String: String] = [:]
        var subnets: [CIDR] = []
        var linkSubnets: [CIDR] = []
        var namedLinkSubnets: [(name: String, subnet: CIDR)] = []
        var wifi: Set<String> = []
        var readAt = Date.distantPast
    }

    private static let freshFor: TimeInterval = 5
    private static let mostRoutes = 4096
    private static let tunnelsAndLoopback = ["lo", "utun", "ipsec", "ppp", "tun", "tap"]

    private let lock = NSLock()
    private var interfaces = Interfaces()
    private var routes: [String: (name: String?, at: Date)] = [:]
    private var generation = 0

    public init() {}

    public func forget() {
        lock.withLock {
            interfaces.readAt = .distantPast
            routes.removeAll(keepingCapacity: true)
            generation &+= 1
        }
    }

    private func current() -> Interfaces {
        let (known, begun) = lock.withLock { (interfaces, generation) }
        if !Due.isDue(known.readAt, every: Self.freshFor, now: Date()) { return known }
        let read = Self.read()
        lock.withLock { if generation == begun { interfaces = read } }
        return read
    }

    public func interface(forLocalAddress localAddress: String) -> NetworkInterface? {
        guard let address = IPAddress(localAddress) else { return nil }
        return current().owners[address.description].map(interface(named:))
    }

    public func isOnLocalSubnet(_ remoteAddress: String) -> Bool {
        guard let address = IPAddress(remoteAddress) else { return false }
        return current().subnets.contains { $0.contains(address) }
    }

    public func isSubnetBroadcast(_ remoteAddress: String) -> Bool {
        LanNetwork.isBroadcast(remoteAddress, of: current().subnets)
    }

    public func isOnLinkSubnet(_ remoteAddress: String) -> Bool {
        guard let address = IPAddress(remoteAddress) else { return false }
        return current().linkSubnets.contains { $0.contains(address) }
    }

    public func linkSubnets(refreshing: Bool = false) -> [(name: String, subnet: CIDR)] {
        if refreshing { lock.withLock { interfaces.readAt = .distantPast } }
        return current().namedLinkSubnets
    }

    public func interface(routingTo remoteAddress: String) -> NetworkInterface? {
        guard let address = IPAddress(remoteAddress) else { return nil }
        let key = address.description, now = Date()
        let (kept, begun) = lock.withLock { (routes[key], generation) }
        if let known = kept, !Due.isDue(known.at, every: Self.freshFor, now: now) {
            return known.name.map(interface(named:))
        }
        let name = Self.routedInterfaceName(to: address)
        lock.withLock {
            guard generation == begun else { return }
            if routes.count >= Self.mostRoutes { routes.removeAll(keepingCapacity: true) }
            routes[key] = (name, now)
        }
        return name.map(interface(named:))
    }

    public func interface(named name: String) -> NetworkInterface {
        let isWiFi = current().wifi.contains(name)
        let kind: NetworkInterface.Kind
        switch name {
        case _ where name.hasPrefix("lo"): kind = .loopback
        case _ where Self.tunnelsAndLoopback.dropFirst().contains(where: name.hasPrefix): kind = .vpn
        case _ where isWiFi: kind = .wifi
        case _ where name.hasPrefix("en") || name.hasPrefix("bridge"): kind = .ethernet
        default: kind = .other
        }
        return NetworkInterface(name: name.isEmpty ? "unknown" : name, kind: kind)
    }

    static func isTunnelOrLoopback(_ name: String) -> Bool { tunnelsAndLoopback.contains(where: name.hasPrefix) }

    static func prefixLength(ofMask mask: [UInt8]) -> Int? {
        let length = engf_netmask_prefix(mask, mask.count)
        return length < 0 ? nil : Int(length)
    }

    static func routedInterfaceName(to address: IPAddress) -> String? {
        let index = engf_route_interface(address.bytes, address.bytes.count)
        guard index > 0 else { return nil }
        var name = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &name) != nil else { return nil }
        return String(decoding: name.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }

    private static func read() -> Interfaces {
        var read = Interfaces()
        var head: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&head) == 0, let first = head {
            defer { freeifaddrs(head) }
            for entry in sequence(first: first, next: { $0.pointee.ifa_next }).map(\.pointee) {
                guard let socketAddress = entry.ifa_addr else { continue }
                let family = Int32(socketAddress.pointee.sa_family)
                guard family == AF_INET || family == AF_INET6, let text = InterfaceInventory.numeric(socketAddress),
                      let address = IPAddress(text) else { continue }
                let name = String(cString: entry.ifa_name)
                read.owners[address.description] = name
                guard !isTunnelOrLoopback(name), let mask = entry.ifa_netmask,
                      let prefix = InterfaceInventory.prefixLength(mask, family: family), prefix > 0,
                      let subnet = CIDR("\(address)/\(prefix)") else { continue }
                read.subnets.append(subnet)
                guard name.hasPrefix("en") else { continue }
                read.linkSubnets.append(subnet)
                if subnet.network.isIPv4, !address.isLinkLocal { read.namedLinkSubnets.append((name, subnet)) }
            }
        }
        read.wifi = Set(CWWiFiClient.shared().interfaceNames() ?? [])
        read.readAt = Date()
        return read
    }
}
