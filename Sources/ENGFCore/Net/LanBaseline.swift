import Foundation



public struct LanDeviceRecord: Identifiable, Codable, Sendable, Hashable {
    public var id: UUID
    public var address: String
    public var mac: String?
    public var vendor: String?
    public var hostname: String?
    public var label: String?
    public var blessed: Bool
    public var firstSeen: Date
    public var lastSeen: Date
    public var source: String

    public var deviceSource: LanDeviceSource { LanDeviceSource(rawValue: source) ?? .arp }

    public init(id: UUID = UUID(), address: String, mac: String? = nil, vendor: String? = nil,
                hostname: String? = nil, label: String? = nil, blessed: Bool = false,
                firstSeen: Date = Date(), lastSeen: Date? = nil,
                source: String = LanDeviceSource.arp.rawValue) {
        self.id = id
        self.address = LanDevices.normalize(ip: address)
        self.mac = mac
        self.vendor = vendor
        self.hostname = hostname
        self.label = label
        self.blessed = blessed
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen ?? firstSeen
        self.source = source
    }
}


public struct LanBaselineStore: Codable, Sendable {
    public static let defaultUntrustedWindow: TimeInterval = 24 * 3600

    public var records: [LanDeviceRecord]

    public init(records: [LanDeviceRecord] = []) {
        self.records = records
    }

    public func record(for address: String) -> LanDeviceRecord? {
        let needle = LanDevices.normalize(ip: address).lowercased()
        return records.first { LanDevices.normalize(ip: $0.address).lowercased() == needle }
    }

    @discardableResult
    public mutating func merge(live: [LanDevice], now: Date = Date()) -> Bool {
        var changed = false
        for device in live {
            let key = device.id.lowercased()
            if let index = records.firstIndex(where: { $0.address.lowercased() == key }) {
                records[index].lastSeen = max(records[index].lastSeen, device.lastSeen, now)
                if let mac = device.mac, records[index].mac != mac { records[index].mac = mac; changed = true }
                if let vendor = device.vendor, records[index].vendor != vendor { records[index].vendor = vendor; changed = true }
                if let hostname = device.hostname, records[index].hostname != hostname {
                    records[index].hostname = hostname; changed = true
                }
            } else {
                changed = true
                records.append(LanDeviceRecord(address: device.ip, mac: device.mac, vendor: device.vendor,
                                               hostname: device.hostname, firstSeen: device.firstSeen,
                                               lastSeen: max(device.lastSeen, now),
                                               source: device.source.rawValue))
            }
        }
        return changed
    }

    public mutating func bless(address: String) {
        guard let index = records.firstIndex(where: { $0.address.lowercased() == LanDevices.normalize(ip: address).lowercased() }) else { return }
        records[index].blessed = true
    }

    public mutating func unbless(address: String) {
        guard let index = records.firstIndex(where: { $0.address.lowercased() == LanDevices.normalize(ip: address).lowercased() }) else { return }
        records[index].blessed = false
    }

    public func newUntrusted(now: Date = Date(), window: TimeInterval? = LanBaselineStore.defaultUntrustedWindow) -> [LanDeviceRecord] {
        records.filter { record in
            guard !record.blessed else { return false }
            if let window { return now.timeIntervalSince(record.firstSeen) <= window }
            return true
        }
    }

    public func snapshot() -> [LanDevice] {
        records.map { record in
            LanDevice(ip: record.address, mac: record.mac, hostname: record.hostname, vendor: record.vendor,
                      source: record.deviceSource, firstSeen: record.firstSeen, lastSeen: record.lastSeen,
                      isTrusted: record.blessed, userLabel: record.label)
        }
    }
}


public protocol SweepCommandRunner: Sendable {
    func run(_ executable: String, _ args: [String]) -> (stdout: String, exitCode: Int32)
}

public enum ArpSweeper {
    public static let maxHosts = 254
    public static let defaultConcurrency = 32
    public static let pingExecutable = "/sbin/ping"
    public static let arpExecutable = "/usr/sbin/arp"

    public static func subnetHosts(_ subnet: String) -> [String]? {
        guard let cidr = CIDR(subnet.trimmingCharacters(in: .whitespaces)), cidr.network.isIPv4 else { return nil }
        guard cidr.prefixLength >= 32 - 8 else { return nil }
        let bytes = cidr.network.bytes
        let networkValue = (UInt32(bytes[0]) << 24) | (UInt32(bytes[1]) << 16) | (UInt32(bytes[2]) << 8) | UInt32(bytes[3])
        let hostCount = 1 << (32 - cidr.prefixLength)
        let skipEdges = cidr.prefixLength < 31
        var hosts: [String] = []
        for offset in 0..<hostCount {
            if skipEdges && (offset == 0 || offset == hostCount - 1) { continue }
            let value = networkValue &+ UInt32(offset)
            hosts.append("\(UInt8((value >> 24) & 0xff)).\(UInt8((value >> 16) & 0xff)).\(UInt8((value >> 8) & 0xff)).\(UInt8(value & 0xff))")
            if hosts.count == maxHosts { break }
        }
        return hosts
    }

    public static func warm(subnet: String, runner: any SweepCommandRunner, concurrency: Int = defaultConcurrency) async -> Int {
        await sweep(subnet: subnet, runner: runner, concurrency: concurrency).count
    }

    public static func sweep(subnet: String, runner: any SweepCommandRunner, concurrency: Int = defaultConcurrency, at now: Date = Date()) async -> [LanDevice] {
        guard let hosts = subnetHosts(subnet), !hosts.isEmpty else { return [] }
        let limit = Swift.max(1, Swift.min(concurrency, hosts.count))
        var start = 0
        while start < hosts.count {
            let end = Swift.min(start + limit, hosts.count)
            await withTaskGroup(of: Void.self) { group in
                for host in hosts[start..<end] {
                    group.addTask {
                        _ = runner.run(pingExecutable, ["-c", "1", "-W", "500", host])
                    }
                }
            }
            start = end
        }
        let table = runner.run(arpExecutable, ["-a"])
        guard table.exitCode == 0 else { return [] }
        return LanDevices.parseArpTable(table.stdout, at: now).devices
    }
}


public struct SpoofEvent: Sendable, Hashable {
    public let ip: String
    public let oldMac: String
    public let newMac: String
    public let at: Date

    public init(ip: String, oldMac: String, newMac: String, at: Date) {
        self.ip = ip
        self.oldMac = oldMac
        self.newMac = newMac
        self.at = at
    }
}

public struct WifiTwinEvent: Sendable, Hashable {
    public let ssid: String
    public let baselineBSSID: String
    public let observedBSSID: String
    public let at: Date

    public init(ssid: String, baselineBSSID: String, observedBSSID: String, at: Date) {
        self.ssid = ssid
        self.baselineBSSID = baselineBSSID
        self.observedBSSID = observedBSSID
        self.at = at
    }
}

public final class SpoofDetector: @unchecked Sendable {
    public static let defaultMaxTrackedIPs = 512

    private struct WifiBaseline {
        let ssid: String
        let bssid: String
        let since: Date
    }

    private let lock = NSLock()
    private var macByIP: [String: String] = [:]
    private var lruOrder: [String] = []
    private var wifiBaselines: [String: WifiBaseline] = [:]
    private let maxTrackedIPs: Int

    public init(maxTrackedIPs: Int = SpoofDetector.defaultMaxTrackedIPs) {
        self.maxTrackedIPs = Swift.max(1, maxTrackedIPs)
    }

    public var trackedIPCount: Int { lock.withLock { macByIP.count } }

    public func observe(ip: String, mac: String, now: Date = Date()) -> SpoofEvent? {
        let address = LanDevices.normalize(ip: ip)
        let canonical = Self.canonicalMAC(mac)
        return lock.withLock {
            touchLocked(address)
            let previous = macByIP[address]
            macByIP[address] = canonical
            guard let previous, previous != canonical else { return nil }
            return SpoofEvent(ip: address, oldMac: previous, newMac: canonical, at: now)
        }
    }

    public func feedWifiContext(ssid: String, bssid: String, now: Date = Date()) {
        let trimmedSSID = ssid.trimmingCharacters(in: .whitespaces)
        let trimmedBSSID = bssid.trimmingCharacters(in: .whitespaces)
        guard !trimmedSSID.isEmpty, !trimmedBSSID.isEmpty else { return }
        lock.withLock {
            wifiBaselines[trimmedSSID.lowercased()] = WifiBaseline(ssid: trimmedSSID, bssid: Self.canonicalMAC(trimmedBSSID), since: now)
        }
    }

    public func checkWifi(ssid: String, bssid: String, now: Date = Date()) -> WifiTwinEvent? {
        let key = ssid.trimmingCharacters(in: .whitespaces).lowercased()
        let observed = Self.canonicalMAC(bssid)
        return lock.withLock {
            guard let baseline = wifiBaselines[key], baseline.bssid != observed else { return nil }
            return WifiTwinEvent(ssid: baseline.ssid, baselineBSSID: baseline.bssid, observedBSSID: observed, at: now)
        }
    }

    public func resetWifiContext() {
        lock.withLock { wifiBaselines = [:] }
    }

    public func resetMACObservations() {
        lock.withLock { macByIP = [:]; lruOrder = [] }
    }

    public func reset() {
        resetMACObservations()
        resetWifiContext()
    }


    private func touchLocked(_ address: String) {
        if let index = lruOrder.firstIndex(of: address) { lruOrder.remove(at: index) }
        lruOrder.append(address)
        while lruOrder.count > maxTrackedIPs {
            let evicted = lruOrder.removeFirst()
            macByIP[evicted] = nil
        }
    }

    static func canonicalMAC(_ mac: String) -> String {
        OuiPrefix.canonicalMAC(mac) ?? mac.trimmingCharacters(in: .whitespaces).lowercased()
    }
}