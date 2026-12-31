import Foundation



public struct LanDeviceRecord: Identifiable, Sendable, Hashable {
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


public struct LanBaselineStore: Sendable {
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

