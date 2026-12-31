import ENGFRust
import Foundation

public final class SpoofDetector {
    public struct Change: Sendable, Hashable {
        public let ip: String
        public let isRouter: Bool
        public let severity: AlertSeverity
        public let old: String, new: String
    }

    public struct Twin: Sendable, Hashable {
        public let ssid: String
        public let known: String, observed: String
    }

    private let spoofing = engf_spoofing_new()

    public init() {}

    deinit { engf_spoofing_free(spoofing) }

    public func observe(_ devices: [LanDevice], trusted: Set<String>) -> [Change] {
        let block = RuleWire.written {
            $0.list(devices) { w, device in
                var flags: UInt8 = device.source == .gateway ? 1 : 0
                if device.source == .ndp, device.flags.contains("r") { flags |= 2 }
                if device.source == .arp || device.source == .ndp, !device.isPermanent, !device.isMulticast { flags |= 4 }
                if trusted.contains(device.ip) { flags |= 8 }
                w.text(device.ip); w.optionalText(device.mac); w.byte(flags)
            }
        }
        guard let answer = engf_spoofing_neighbours(spoofing, block.bytes, block.bytes.count) else { return [] }
        var read = PcapBlock(answer)
        return read.list {
            Change(ip: $0.text(), isRouter: $0.flag(), severity: AlertSeverity(wireCode: $0.number(UInt8.self)), old: $0.text(), new: $0.text())
        }
    }

    public func observe(ssid: String, accessPoint: String) -> Twin? {
        let block = RuleWire.written { $0.text(ssid); $0.text(accessPoint) }
        guard let answer = engf_spoofing_wifi(spoofing, block.bytes, block.bytes.count) else { return nil }
        var read = PcapBlock(answer)
        return Twin(ssid: read.text(), known: read.text(), observed: read.text())
    }

    public func forgetAddresses() { engf_spoofing_forget_addresses(spoofing) }
}
