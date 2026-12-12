import Foundation


public enum LanDeviceSource: String, Sendable, Codable, CaseIterable, Hashable {
    case manual, arp, ndp, dns, mdns, gateway, flow
    case ping, netbios, ssdp, snmp, mndp, service, modbus, enip, lldp, cdp, dcp

    public var reliability: Int {
        switch self {
        case .manual: 4
        case .arp, .ndp, .gateway: 3
        case .dns, .flow, .ping, .netbios, .ssdp, .snmp, .mndp, .service, .modbus, .enip, .lldp, .cdp, .dcp: 2
        case .mdns: 1
        }
    }
    public var title: String {
        switch self {
        case .manual: "Manual"; case .arp: "ARP"; case .ndp: "NDP"; case .dns: "DNS"
        case .mdns: "Bonjour"; case .gateway: "Route"; case .flow: "Traffic"
        case .ping: "Ping"; case .netbios: "NetBIOS"; case .ssdp: "SSDP"; case .snmp: "SNMP"; case .mndp: "MNDP"
        case .service: "SSH or HTTP"; case .modbus: "Modbus"; case .enip: "EtherNet/IP"
        case .lldp: "LLDP"; case .cdp: "CDP"; case .dcp: "PROFINET DCP"
        }
    }
}

public struct LanDevice: Sendable, Codable, Hashable, Identifiable {
    public var ip: String
    public var interface: String?
    public var mac: String?
    public var hostname: String?
    public var vendor: String?
    public var source: LanDeviceSource
    public var firstSeen: Date
    public var lastSeen: Date
    public var isTrusted: Bool
    public var userLabel: String?
    public var flags: [String]
    public var sources: Set<LanDeviceSource>
    public var about = LanDescription()

    public var id: String { ip }

    public init(ip: String, interface: String? = nil, mac: String? = nil, hostname: String? = nil,
                vendor: String? = nil, source: LanDeviceSource = .arp, firstSeen: Date = Date(),
                lastSeen: Date? = nil, isTrusted: Bool = false, userLabel: String? = nil, flags: [String] = []) {
        self.ip = LanDevices.normalize(ip: ip)
        self.interface = interface
        self.mac = mac.flatMap(OuiPrefix.canonicalMAC)
        self.hostname = hostname
        self.vendor = vendor ?? self.mac.flatMap(OuiPrefix.vendor(forMAC:))
        self.source = source
        self.firstSeen = firstSeen
        self.lastSeen = lastSeen ?? firstSeen
        self.isTrusted = isTrusted
        self.userLabel = userLabel
        self.flags = flags
        self.sources = [source]
    }

    public var address: IPAddress? { IPAddress(ip) }
    public var isIPv6: Bool { address?.isIPv6 ?? ip.contains(":") }
    public var isMulticast: Bool { address?.isMulticast ?? false }
    public var isLoopback: Bool { ip == "127.0.0.1" || ip == "::1" }
    public var isLinkLocal: Bool { ip.hasPrefix("169.254.") || ip.lowercased().hasPrefix("fe80") }
    public var hasPrivateMAC: Bool { mac.map(OuiPrefix.isLocallyAdministered) ?? false }
    public var isPermanent: Bool { flags.contains("permanent") }
    public var isRandomizedMAC: Bool { hasPrivateMAC && vendor == nil }
    public var displayName: String { userLabel ?? hostname ?? vendor ?? ip }
    public var vendorSummary: String {
        if let vendor { return vendor }
        return isRandomizedMAC ? "Private address" : "Vendor unknown"
    }
}

public struct LanTableParse: Sendable, Hashable {
    public var devices: [LanDevice]
    public var skippedLines: [String]
    public var lineCount = 0
    public var parsedCount = 0
    public var incompleteCount = 0
    public var permanentCount = 0
    public var ipWithoutMACCount = 0

    public init() { self.devices = []; self.skippedLines = [] }
}

public enum LanDevices {
    public static func normalize(ip: String) -> String {
        let bare = String(ip.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)[0])
            .trimmingCharacters(in: .whitespaces)
        return IPAddress(bare)?.description ?? bare.lowercased()
    }

    public static func isRandomizedMAC(_ mac: String) -> Bool {
        OuiPrefix.isLocallyAdministered(mac) && OuiPrefix.vendor(forMAC: mac) == nil
    }

    public static func lanVisible(_ device: LanDevice) -> Bool {
        !device.isMulticast && !device.isLoopback
    }

    public static func stale(_ devices: [LanDevice], olderThan interval: TimeInterval, now: Date = Date()) -> [LanDevice] {
        devices.filter { now.timeIntervalSince($0.lastSeen) > interval }
    }

    public static func recent(_ devices: [LanDevice], within interval: TimeInterval, now: Date = Date()) -> [LanDevice] {
        devices.filter { now.timeIntervalSince($0.lastSeen) <= interval }
    }


    public static func parseArpTable(_ text: String, at now: Date = Date()) -> LanTableParse {
        var result = LanTableParse()
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            result.lineCount += 1
            let lower = line.lowercased()
            if lower.contains("incomplete") || lower.contains("no ether") {
                result.incompleteCount += 1
                result.skippedLines.append(line)
                continue
            }
            var hostname: String?
            var hostToken = line
            var macSearch = line
            if let open = line.firstIndex(of: "("), let close = line.firstIndex(of: ")"), open < close {
                let name = String(line[..<open]).trimmingCharacters(in: .whitespaces)
                hostname = (name.isEmpty || name == "?") ? nil : name
                hostToken = String(line[line.index(after: open)..<close])
                macSearch = String(line[line.index(after: close)...])
            }
            guard let ip = IPAddress(hostToken) ?? firstAddress(in: line) else { continue }
            guard let mac = firstMAC(in: macSearch) else {
                result.ipWithoutMACCount += 1
                result.skippedLines.append(line)
                continue
            }
            let interface = interfaceAfter("on", in: line)
            let flags = tableFlags(in: lower)
            if flags.contains("permanent") { result.permanentCount += 1 }
            result.devices.append(LanDevice(ip: ip.description, interface: interface, mac: mac, hostname: hostname,
                                            source: .arp, firstSeen: now, lastSeen: now, flags: flags))
            result.parsedCount += 1
        }
        return result
    }


    public static func parseNDPTable(_ text: String, at now: Date = Date()) -> LanTableParse {
        var result = LanTableParse()
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            result.lineCount += 1
            let tokens = line.split(separator: " ", omittingEmptySubsequences: true).map(String.init)
            guard tokens.count >= 2, let neighbor = tokens.first else { continue }
            let parts = neighbor.split(separator: "%", maxSplits: 1, omittingEmptySubsequences: false)
            let zone = parts.count > 1 && !parts[1].isEmpty ? String(parts[1]) : nil
            guard let address = IPAddress(String(parts[0])) else {
                continue
            }
            let lower = line.lowercased()
            if lower.contains("incomplete") || lower.contains("no ether") {
                result.incompleteCount += 1
                result.skippedLines.append(line)
                continue
            }
            guard let mac = OuiPrefix.canonicalMAC(tokens[1]) else {
                result.ipWithoutMACCount += 1
                result.skippedLines.append(line)
                continue
            }
            let interface = (tokens.count > 2 ? tokens[2] : nil) ?? zone
            let flags = tableFlags(in: lower)
            if flags.contains("permanent") { result.permanentCount += 1 }
            result.devices.append(LanDevice(ip: address.description, interface: interface, mac: mac,
                                            source: .ndp, firstSeen: now, lastSeen: now, flags: flags))
            result.parsedCount += 1
        }
        return result
    }


    public static func merge(_ known: [LanDevice], _ discovered: [LanDevice], at now: Date = Date()) -> [LanDevice] {
        var byIP: [String: LanDevice] = [:]
        for device in known { byIP[device.id] = device }
        for fresh in discovered {
            guard let existing = byIP[fresh.id] else { byIP[fresh.id] = fresh; continue }
            byIP[fresh.id] = merge(existing, fresh, at: now)
        }
        return byIP.values.sorted { lhs, rhs in
            let a = lhs.address?.bytes ?? [], b = rhs.address?.bytes ?? []
            if a != b { return a.lexicographicallyPrecedes(b) }
            return lhs.ip < rhs.ip
        }
    }

    public static func merge(_ known: LanDevice, _ fresh: LanDevice, at now: Date = Date()) -> LanDevice {
        var out = known
        out.firstSeen = min(known.firstSeen, fresh.firstSeen)
        out.lastSeen = max(known.lastSeen, fresh.lastSeen, now)
        out.source = fresh.source.reliability >= known.source.reliability ? fresh.source : known.source
        if let freshMAC = fresh.mac, freshMAC != known.mac {
            let knownIsPrivate = known.mac.map(isRandomizedMAC) ?? true
            if knownIsPrivate || !isRandomizedMAC(freshMAC) {
                out.mac = freshMAC
                out.vendor = OuiPrefix.vendor(forMAC: freshMAC)
            }
        }
        out.hostname = fresh.hostname ?? known.hostname
        out.interface = fresh.interface ?? known.interface
        out.flags = fresh.flags
        out.sources = known.sources.union(fresh.sources)
        out.about = LanDescription(name: fresh.about.name ?? known.about.name, vendor: fresh.about.vendor ?? known.about.vendor,
                                   kind: fresh.about.kind ?? known.about.kind, model: fresh.about.model ?? known.about.model,
                                   os: fresh.about.os ?? known.about.os)
        out.isTrusted = known.isTrusted || fresh.isTrusted
        out.userLabel = known.userLabel ?? fresh.userLabel
        return out
    }


    static func firstMAC(in line: String) -> String? {
        for raw in line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "," || $0 == "(" }) {
            var token = String(raw)
            while let last = token.last, !last.isHexDigit && last != ":" && last != "-" { token.removeLast() }
            var candidate = Substring(token)
            while candidate.count >= 11 {
                if let mac = OuiPrefix.canonicalMAC(String(candidate)) { return mac }
                candidate = candidate.dropLast()
            }
        }
        return nil
    }

    static func firstAddress(in line: String) -> IPAddress? {
        for raw in line.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "(" || $0 == ")" }) {
            if let address = IPAddress(String(raw)) { return address }
        }
        return nil
    }

    static func interfaceAfter(_ keyword: String, in line: String) -> String? {
        let parts = line.split(separator: " ", omittingEmptySubsequences: true)
        guard let index = parts.firstIndex(where: { $0.lowercased() == keyword }), parts.indices.contains(index + 1) else { return nil }
        let name = String(parts[index + 1])
        return name.allSatisfy { $0.isLetter || $0.isNumber } ? name : nil
    }

    static func tableFlags(in lowerLine: String) -> [String] {
        let known = ["permanent", "published", "static", "dynamic", "temp", "reject", "blackhole",
                     "reachable", "stale", "delay", "probe", "cached", "cloned", "ifscope"]
        var found: [String] = []
        for token in lowerLine.split(whereSeparator: { $0 == " " || $0 == "\t" || $0 == "[" || $0 == "]" }) {
            let t = String(token)
            if known.contains(t) { found.append(t) }
        }
        for token in lowerLine.split(whereSeparator: { $0 == " " || $0 == "\t" })
        where token.count == 1 && token.allSatisfy(\.isLetter) && !found.contains(String(token)) {
            found.append(String(token))
        }
        return found
    }
}
