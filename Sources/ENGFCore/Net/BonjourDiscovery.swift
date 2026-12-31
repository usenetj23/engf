import Foundation
#if canImport(Darwin)
import Darwin
#endif
#if canImport(dnssd)
import dnssd
#endif



public enum BonjourServiceKind: String, Sendable, Codable, CaseIterable, Hashable {
    case printer
    case scanner
    case airplayTV
    case homeKitHome
    case castDevice
    case spotifyConnect
    case fileShare
    case remoteDesktop
    case ssh
    case camera
    case other

    public var kindHint: String {
        switch self {
        case .printer: stored("Printer")
        case .scanner: stored("Scanner")
        case .airplayTV: stored("AirPlay receiver")
        case .homeKitHome: stored("HomeKit accessory")
        case .castDevice: "Chromecast"
        case .spotifyConnect: "Spotify Connect"
        case .fileShare: stored("File share")
        case .remoteDesktop: stored("Screen sharing")
        case .ssh: "SSH"
        case .camera: stored("Camera")
        case .other: stored("Bonjour service")
        }
    }

    public static let dnsServiceTypes: [String: BonjourServiceKind] = {
        let known = LanAnswer.serviceTypes.read([]) { $0.list { entry(&$0) } } ?? []
        return Dictionary(known, uniquingKeysWith: { first, _ in first })
    }()

    fileprivate static func entry(_ reader: inout WireReader) -> (String, BonjourServiceKind)? {
        guard let number = reader.number(UInt8.self), let type = reader.text(), allCases.indices.contains(Int(number)) else { return nil }
        return (type, allCases[Int(number)])
    }

    public static func classify(serviceType: String) -> BonjourServiceKind {
        LanAnswer.serviceType.read(Array(serviceType.utf8)) { entry(&$0)?.1 } ?? .other
    }
}


public struct BonjourBrowsePlan: Sendable, Hashable {
    public static let defaultMaxSimultaneousBrowsers = 16

    public static var defaultServiceTypes: [String] { BonjourServiceKind.dnsServiceTypes.keys.sorted() }

    public var serviceTypes: [String]
    public var maxSimultaneousBrowsers: Int

    public init(serviceTypes: [String] = BonjourBrowsePlan.defaultServiceTypes,
                maxSimultaneousBrowsers: Int = BonjourBrowsePlan.defaultMaxSimultaneousBrowsers) {
        self.serviceTypes = serviceTypes
        self.maxSimultaneousBrowsers = max(1, maxSimultaneousBrowsers)
    }

    public static func normalized(serviceType raw: String) -> String? {
        LanAnswer.serviceType.read(Array(raw.utf8)) { BonjourServiceKind.entry(&$0)?.0 }
    }

    public var browsableServiceTypes: [String] {
        var seen: Set<String> = []
        var out: [String] = []
        for raw in serviceTypes {
            guard let type = Self.normalized(serviceType: raw) else { continue }
            if seen.insert(type).inserted { out.append(type) }
        }
        return out
    }

    public var rejectedServiceTypes: [String] {
        serviceTypes.filter { Self.normalized(serviceType: $0) == nil }
    }

    public var browserWindows: [[String]] {
        let types = browsableServiceTypes
        guard !types.isEmpty else { return [] }
        var windows: [[String]] = []
        var index = 0
        while index < types.count {
            windows.append(Array(types[index..<min(index + maxSimultaneousBrowsers, types.count)]))
            index += maxSimultaneousBrowsers
        }
        return windows
    }

    public var windowCount: Int { browserWindows.count }
}


public enum BonjourDiscovery {
    public static func usableAddresses(_ addresses: [String]) -> [String] {
        var out: [String] = []
        for raw in addresses {
            let bare = String(raw.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)[0])
                .trimmingCharacters(in: .whitespaces)
            guard let address = IPAddress(bare) else { continue }
            if address.isMulticast || address.isBroadcast { continue }
            if address.isIPv4 {
                if address.bytes[0] == 127 || address.bytes == [0, 0, 0, 0] { continue }
            } else {
                if address.bytes == [UInt8](repeating: 0, count: 16) { continue }
                if address.bytes == [UInt8](repeating: 0, count: 15) + [1] { continue }
            }
            out.append(address.description)
        }
        return out.sorted { lhs, rhs in
            let lhsLocal = lhs.hasPrefix("169.254.") || lhs.lowercased().hasPrefix("fe80")
            let rhsLocal = rhs.hasPrefix("169.254.") || rhs.lowercased().hasPrefix("fe80")
            if lhsLocal != rhsLocal { return !lhsLocal }
            let lhsV6 = lhs.contains(":"), rhsV6 = rhs.contains(":")
            if lhsV6 != rhsV6 { return !lhsV6 }
            return lhs < rhs
        }
    }

    public static func hitKey(instance: String?, serviceType: String?, interfaceName: String?, ip: String) -> String {
        let type = BonjourBrowsePlan.normalized(serviceType: serviceType ?? "") ?? (serviceType ?? "").lowercased()
        return [instance ?? "", type, interfaceName ?? "", ip].joined(separator: "\u{1f}")
    }

    public static func device(hostName: String?, addresses: [String], serviceType: String?,
                              interfaceName: String?, now: Date = Date()) -> LanDevice? {
        guard let ip = usableAddresses(addresses).first else { return nil }
        var name = (hostName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        while name.hasSuffix(".") { name.removeLast() }
        name = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return LanDevice(ip: ip, interface: interfaceName, mac: nil,
                         hostname: name.isEmpty ? nil : name, vendor: nil,
                         source: .mdns, firstSeen: now, lastSeen: now, flags: [])
    }
}

public func bonjourDevice(hostName: String?, addresses: [String], serviceType: String?,
                          interfaceName: String?, now: Date = Date()) -> LanDevice? {
    BonjourDiscovery.device(hostName: hostName, addresses: addresses, serviceType: serviceType,
                            interfaceName: interfaceName, now: now)
}

#if canImport(dnssd)

public final class BonjourWatcher: @unchecked Sendable {
    public struct Observation: Sendable, Hashable {
        public let device: LanDevice
        public let kind: BonjourServiceKind
        public let serviceType: String
    }

    private struct Open {
        let ref: DNSServiceRef
        let context: UnsafeMutableRawPointer
    }

    private struct Pending {
        let open: Open
        let instance: String?
        let serviceType: String
        let interfaceName: String
        var about = LanDescription()
    }

    fileprivate final class Context {
        let watcher: BonjourWatcher
        let key: String
        init(_ watcher: BonjourWatcher, key: String) { self.watcher = watcher; self.key = key }
        static func binding(_ pointer: UnsafeMutableRawPointer) -> Context {
            Unmanaged<Context>.fromOpaque(pointer).takeUnretainedValue()
        }
    }

    private let plan: BonjourBrowsePlan
    private let queue: DispatchQueue
    private let stream: AsyncStream<Observation>
    private let continuation: AsyncStream<Observation>.Continuation

    private var browsers: [String: Open] = [:]
    private var resolving: [String: Pending] = [:]
    private var addring: [String: Pending] = [:]
    private var seen: Set<String> = []
    private var nextKey = 0
    private var windowIndex = 0
    private var stopped = false

    public init(plan: BonjourBrowsePlan = BonjourBrowsePlan(),
                queueLabel: String = "io.github.usenetj23.engf.bonjour.watcher") {
        self.plan = plan
        self.queue = DispatchQueue(label: queueLabel, qos: .utility)
        let made = AsyncStream.makeStream(of: Observation.self, bufferingPolicy: .unbounded)
        self.stream = made.stream
        self.continuation = made.continuation
        self.continuation.onTermination = { [weak self] _ in
            guard let self else { return }
            self.queue.async { self.teardown() }
        }
    }

    public func results() -> AsyncStream<Observation> { stream }

    public func start() { queue.sync { guard !self.stopped else { return }; self.open(window: 0) } }

    public func advance() {
        queue.sync {
            guard !self.stopped else { return }
            let windows = self.plan.windowCount
            guard windows > 0 else { return }
            self.open(window: (self.windowIndex + 1) % windows)
        }
    }

    public func stop() { queue.sync { self.teardown() } }


    private func teardown() {
        guard !stopped else { return }
        stopped = true
        for open in browsers.values { close(open) }
        for pending in resolving.values { close(pending.open) }
        for pending in addring.values { close(pending.open) }
        browsers.removeAll()
        resolving.removeAll()
        addring.removeAll()
        continuation.finish()
    }

    private func open(window index: Int) {
        closeBrowsers()
        seen.removeAll()
        let windows = plan.browserWindows
        guard index < windows.count else { return }
        windowIndex = index
        for type in windows[index] { beginBrowse(type) }
    }

    private func closeBrowsers() {
        for open in browsers.values { close(open) }
        browsers.removeAll()
    }

    private func close(_ open: Open) {
        DNSServiceRefDeallocate(open.ref)
        Unmanaged<Context>.fromOpaque(open.context).release()
    }

    private func beginBrowse(_ type: String) {
        let context = Unmanaged.passRetained(Context(self, key: type)).toOpaque()
        var ref: DNSServiceRef?
        let failure = type.withCString { regtype in
            DNSServiceBrowse(&ref, 0, 0, regtype, nil, browseReply, context)
        }
        guard failure == kDNSServiceErr_NoError, let ref else {
            Unmanaged<Context>.fromOpaque(context).release()
            return
        }
        _ = DNSServiceSetDispatchQueue(ref, queue)
        browsers[type] = Open(ref: ref, context: context)
    }

    func handleBrowse(flags: DNSServiceFlags, interfaceIndex: UInt32, error: DNSServiceErrorType,
                      instance: String?, regtype: String?, domain: String?) {
        guard !stopped, error == kDNSServiceErr_NoError, flags & kDNSServiceFlagsAdd != 0,
              let instance, let regtype, let interfaceName = Self.interfaceName(interfaceIndex)
        else { return }
        let key = newKey("resolve")
        let context = Unmanaged.passRetained(Context(self, key: key)).toOpaque()
        var ref: DNSServiceRef?
        let failure = instance.withCString { name in
            regtype.withCString { type in
                DNSServiceResolve(&ref, 0, interfaceIndex, name, type, domain, resolveReply, context)
            }
        }
        guard failure == kDNSServiceErr_NoError, let ref else {
            Unmanaged<Context>.fromOpaque(context).release()
            return
        }
        _ = DNSServiceSetDispatchQueue(ref, queue)
        resolving[key] = Pending(open: Open(ref: ref, context: context), instance: instance,
                                 serviceType: BonjourBrowsePlan.normalized(serviceType: regtype) ?? regtype,
                                 interfaceName: interfaceName)
    }

    func handleResolve(flags: DNSServiceFlags, key: String, error: DNSServiceErrorType, target: String?, txt: [UInt8]) {
        guard var pending = resolving[key] else { return }
        pending.about = LanDescription.bonjour(serviceType: pending.serviceType, record: txt)
        if error == kDNSServiceErr_NoError, !stopped, let target { beginAddressLookup(target: target, from: pending) }
        if error != kDNSServiceErr_NoError || flags & kDNSServiceFlagsMoreComing == 0 {
            resolving[key] = nil
            close(pending.open)
        }
    }

    private func beginAddressLookup(target: String, from pending: Pending) {
        let key = newKey("addr")
        let context = Unmanaged.passRetained(Context(self, key: key)).toOpaque()
        var ref: DNSServiceRef?
        let families = DNSServiceProtocol(kDNSServiceProtocol_IPv4) | DNSServiceProtocol(kDNSServiceProtocol_IPv6)
        let failure = target.withCString { host in
            DNSServiceGetAddrInfo(&ref, 0, 0, families, host, addrReply, context)
        }
        guard failure == kDNSServiceErr_NoError, let ref else {
            Unmanaged<Context>.fromOpaque(context).release()
            return
        }
        _ = DNSServiceSetDispatchQueue(ref, queue)
        addring[key] = Pending(open: Open(ref: ref, context: context), instance: pending.instance,
                               serviceType: pending.serviceType, interfaceName: pending.interfaceName, about: pending.about)
    }

    func handleAddress(flags: DNSServiceFlags, key: String, error: DNSServiceErrorType,
                       address: UnsafePointer<sockaddr>?) {
        guard let pending = addring[key] else { return }
        if error == kDNSServiceErr_NoError, !stopped, let address, let text = Self.numericAddress(address) {
            emit(text: text, pending: pending)
        }
        if error != kDNSServiceErr_NoError || flags & kDNSServiceFlagsMoreComing == 0 {
            addring[key] = nil
            close(pending.open)
        }
    }

    private func emit(text: String, pending: Pending) {
        guard var device = bonjourDevice(hostName: pending.instance, addresses: [text],
                                         serviceType: pending.serviceType,
                                         interfaceName: pending.interfaceName, now: Date()) else { return }
        device.about = pending.about
        let dedupe = BonjourDiscovery.hitKey(instance: pending.instance, serviceType: pending.serviceType,
                                             interfaceName: pending.interfaceName, ip: device.ip)
        guard seen.insert(dedupe).inserted else { return }
        continuation.yield(Observation(device: device,
                                       kind: BonjourServiceKind.classify(serviceType: pending.serviceType),
                                       serviceType: pending.serviceType))
    }

    private func newKey(_ prefix: String) -> String { nextKey += 1; return "\(prefix).\(nextKey)" }

    static func interfaceName(_ index: UInt32) -> String? {
        guard index > 1 else { return nil }
        var buffer = [CChar](repeating: 0, count: Int(IF_NAMESIZE))
        guard if_indextoname(index, &buffer) != nil else { return nil }
        return decoded(buffer)
    }

    static func numericAddress(_ address: UnsafePointer<sockaddr>) -> String? {
        var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
        let length: socklen_t
        switch address.pointee.sa_family {
        case UInt8(AF_INET):
            length = socklen_t(MemoryLayout<sockaddr_in>.size)
        case UInt8(AF_INET6):
            length = socklen_t(MemoryLayout<sockaddr_in6>.size)
            if address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1, { $0.pointee.sin6_scope_id }) == 1 {
                return nil
            }
        default: return nil
        }
        guard getnameinfo(address, length, &host, socklen_t(host.count), nil, 0, NI_NUMERICHOST) == 0 else { return nil }
        return decoded(host)
    }

    static func decoded(_ buffer: [CChar]) -> String {
        String(decoding: buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}


private func browseReply(ref: DNSServiceRef?, flags: DNSServiceFlags, interfaceIndex: UInt32,
                         errorCode: DNSServiceErrorType, serviceName: UnsafePointer<CChar>?,
                         regtype: UnsafePointer<CChar>?, replyDomain: UnsafePointer<CChar>?,
                         context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let binding = BonjourWatcher.Context.binding(context)
    binding.watcher.handleBrowse(flags: flags, interfaceIndex: interfaceIndex, error: errorCode,
                                 instance: serviceName.map { String(cString: $0) },
                                 regtype: regtype.map { String(cString: $0) },
                                 domain: replyDomain.map { String(cString: $0) })
}

private func resolveReply(ref: DNSServiceRef?, flags: DNSServiceFlags, interfaceIndex: UInt32,
                          errorCode: DNSServiceErrorType, fullname: UnsafePointer<CChar>?,
                          hosttarget: UnsafePointer<CChar>?, port: UInt16, txtLength: UInt16,
                          txtRecord: UnsafePointer<UInt8>?, context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let binding = BonjourWatcher.Context.binding(context)
    binding.watcher.handleResolve(flags: flags, key: binding.key, error: errorCode,
                                  target: hosttarget.map { String(cString: $0) },
                                  txt: txtRecord.map { Array(UnsafeBufferPointer(start: $0, count: Int(txtLength))) } ?? [])
}

private func addrReply(ref: DNSServiceRef?, flags: DNSServiceFlags, interfaceIndex: UInt32,
                       errorCode: DNSServiceErrorType, hostname: UnsafePointer<CChar>?,
                       address: UnsafePointer<sockaddr>?, ttl: UInt32,
                       context: UnsafeMutableRawPointer?) {
    guard let context else { return }
    let binding = BonjourWatcher.Context.binding(context)
    binding.watcher.handleAddress(flags: flags, key: binding.key, error: errorCode, address: address)
}
#endif
