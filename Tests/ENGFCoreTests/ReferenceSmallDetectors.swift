import Foundation
@testable import ENGFCore


struct ReferenceSpoofEvent: Sendable, Hashable {
    let ip: String
    let oldMac: String
    let newMac: String
    let at: Date

    init(ip: String, oldMac: String, newMac: String, at: Date) {
        self.ip = ip
        self.oldMac = oldMac
        self.newMac = newMac
        self.at = at
    }
}

struct ReferenceWifiTwinEvent: Sendable, Hashable {
    let ssid: String
    let baselineBSSID: String
    let observedBSSID: String
    let at: Date

    init(ssid: String, baselineBSSID: String, observedBSSID: String, at: Date) {
        self.ssid = ssid
        self.baselineBSSID = baselineBSSID
        self.observedBSSID = observedBSSID
        self.at = at
    }
}

final class ReferenceSpoofDetector: @unchecked Sendable {
    static let defaultMaxTrackedIPs = 512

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

    init(maxTrackedIPs: Int = ReferenceSpoofDetector.defaultMaxTrackedIPs) {
        self.maxTrackedIPs = Swift.max(1, maxTrackedIPs)
    }

    var trackedIPCount: Int { lock.withLock { macByIP.count } }

    func observe(ip: String, mac: String, now: Date = Date()) -> ReferenceSpoofEvent? {
        let address = LanDevices.normalize(ip: ip)
        let canonical = Self.canonicalMAC(mac)
        return lock.withLock {
            touchLocked(address)
            let previous = macByIP[address]
            macByIP[address] = canonical
            guard let previous, previous != canonical else { return nil }
            return ReferenceSpoofEvent(ip: address, oldMac: previous, newMac: canonical, at: now)
        }
    }

    func feedWifiContext(ssid: String, bssid: String, now: Date = Date()) {
        let trimmedSSID = ssid.trimmingCharacters(in: .whitespaces)
        let trimmedBSSID = bssid.trimmingCharacters(in: .whitespaces)
        guard !trimmedSSID.isEmpty, !trimmedBSSID.isEmpty else { return }
        lock.withLock {
            wifiBaselines[trimmedSSID.lowercased()] = WifiBaseline(ssid: trimmedSSID, bssid: Self.canonicalMAC(trimmedBSSID), since: now)
        }
    }

    func checkWifi(ssid: String, bssid: String, now: Date = Date()) -> ReferenceWifiTwinEvent? {
        let key = ssid.trimmingCharacters(in: .whitespaces).lowercased()
        let observed = Self.canonicalMAC(bssid)
        return lock.withLock {
            guard let baseline = wifiBaselines[key], baseline.bssid != observed else { return nil }
            return ReferenceWifiTwinEvent(ssid: baseline.ssid, baselineBSSID: baseline.bssid, observedBSSID: observed, at: now)
        }
    }

    func resetWifiContext() {
        lock.withLock { wifiBaselines = [:] }
    }

    func resetMACObservations() {
        lock.withLock { macByIP = [:]; lruOrder = [] }
    }

    func reset() {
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

extension ReferenceSpoofDetector {
    func neighbours(_ discovered: [LanDevice], trusted: Set<String>, now: Date) -> [String] {
        let gateways = Set(discovered.filter { $0.source == .gateway }.map(\.ip)
                           + discovered.filter { $0.source == .ndp && $0.flags.contains("r") }.map(\.ip))
        var macsByIP: [String: Set<String>] = [:]
        for device in discovered where device.source == .arp || device.source == .ndp {
            guard let mac = device.mac, !device.isPermanent, !device.isMulticast else { continue }
            macsByIP[device.ip, default: []].insert(mac)
        }
        var found: [String] = []
        for (ip, macs) in macsByIP.sorted(by: { $0.key < $1.key }) {
            guard macs.count == 1, let mac = macs.first, let event = observe(ip: ip, mac: mac, now: now) else { continue }
            let isGateway = gateways.contains(ip)
            guard isGateway || trusted.contains(ip) else { continue }
            found.append("\(ip) \(isGateway) \(isGateway ? AlertSeverity.critical : .warning) \(event.oldMac) \(event.newMac)")
        }
        return found
    }

    func wifi(ssid: String, bssid: String, now: Date) -> String? {
        if let event = checkWifi(ssid: ssid, bssid: bssid, now: now) { return "\(event.ssid) \(event.baselineBSSID) \(event.observedBSSID)" }
        feedWifiContext(ssid: ssid, bssid: bssid, now: now)
        return nil
    }
}

struct ReferenceUploadMeter: Sendable {
    static let window: TimeInterval = 3600

    private struct Sample { let id: String, time: Date, bytes: UInt64 }
    private var samples: [Sample] = []
    private var counted: [String: UInt64] = [:]
    private var lastLook: Date?

    init() {}

    mutating func begin(with saved: [Connection], now: Date) {
        let cutoff = now.addingTimeInterval(-Self.window)
        for c in saved where c.direction == .outgoing && c.firstSeen < cutoff { counted[c.id] = c.bytesSent }
    }

    mutating func observe(_ connections: [Connection], now: Date) -> [String: UInt64] {
        let cutoff = now.addingTimeInterval(-Self.window)
        let known = min(cutoff, lastLook ?? cutoff)
        lastLook = now
        samples.removeAll { $0.time < cutoff || $0.time > now }
        for c in connections where c.direction == .outgoing {
            let before = counted[c.id] ?? (c.firstSeen >= known ? 0 : c.bytesSent)
            let grown = c.bytesSent >= before ? c.bytesSent - before : c.bytesSent
            counted[c.id] = c.bytesSent
            if grown > 0 { samples.append(Sample(id: c.id, time: min(max(c.lastSeen, cutoff), now), bytes: grown)) }
        }
        return samples.reduce(into: [:]) { $0[$1.id, default: 0] += $1.bytes }
    }

    mutating func forget(historyCount: Int, isKept: (String) -> Bool) {
        guard counted.count > historyCount else { return }
        counted = counted.filter { isKept($0.key) }
    }
}

struct ReferenceDNSLookupWatch: Sendable {
    static let window: TimeInterval = 600
    static let txtFloor = 40
    static let nameFloor = 25
    static let factor = 4.0
    static let smoothing = 0.2
    static let dataTypes: Set<String> = ["TXT", "NULL"]
    static let maxTracked = 256

    struct Finding: Sendable, Hashable {
        var application: String
        var txtCount: Int
        var usualTXT: Double
        var domain: String?
        var names: Int
        var usualNames: Double
        var occurredAt: Date
    }

    private var txtAverage: [String: Double] = [:]
    private var nameAverage: [String: Double] = [:]
    private var firstSeen: [String: Date] = [:]
    static let learningTime: TimeInterval = 2 * window

    init() {}

    mutating func observe(_ records: [DNSQueryRecord], now: Date) -> [Finding] {
        let since = now.addingTimeInterval(-Self.window)
        var txt: [String: Int] = [:]
        var names: [String: [String: Set<String>]] = [:]
        var last: [String: Date] = [:]
        var asked = Set<String>()
        for r in records where r.time >= since {
            guard let app = r.application, !app.isEmpty, !r.name.isEmpty else { continue }
            asked.insert(app)
            if Self.dataTypes.contains(r.type) { txt[app, default: 0] += 1 }
            if !SharedInfrastructure.isCloudEdgeHost(r.name) {
                names[app, default: [:]][DomainName.baseDomain(of: r.name), default: []].insert(r.name.lowercased())
            }
            last[app] = max(last[app] ?? .distantPast, r.time)
        }
        var findings: [Finding] = []
        for app in asked.sorted() {
            let count = txt[app] ?? 0
            let (domain, distinct) = (names[app] ?? [:]).map { ($0.key, $0.value.count) }.max { a, b in (a.1, b.0) < (b.1, a.0) } ?? (nil, 0)
            let usualTXT = txtAverage[app] ?? 0, usualNames = nameAverage[app] ?? 0
            let manyTXT = count >= Self.txtFloor && Double(count) >= Self.factor * usualTXT
            let manyNames = distinct >= Self.nameFloor && Double(distinct) >= Self.factor * usualNames
            let first = firstSeen[app] ?? now
            if firstSeen[app] == nil { firstSeen[app] = now }
            let learning = now.timeIntervalSince(first) < Self.learningTime
            if !learning, manyTXT || manyNames {
                findings.append(Finding(application: app, txtCount: count, usualTXT: usualTXT, domain: manyNames ? domain : nil,
                                        names: distinct, usualNames: usualNames, occurredAt: last[app] ?? now))
            } else {
                txtAverage[app] = learn(usualTXT, Double(count), known: txtAverage[app] != nil)
                nameAverage[app] = learn(usualNames, Double(distinct), known: nameAverage[app] != nil)
            }
        }
        for app in txtAverage.keys where !asked.contains(app) {
            txtAverage[app] = learn(txtAverage[app] ?? 0, 0, known: true)
            nameAverage[app] = learn(nameAverage[app] ?? 0, 0, known: true)
        }
        if txtAverage.count > Self.maxTracked {
            for app in txtAverage.filter({ $0.value < 0.5 }).keys { txtAverage[app] = nil; nameAverage[app] = nil; firstSeen[app] = nil }
        }
        return findings
    }

    private func learn(_ average: Double, _ sample: Double, known: Bool) -> Double {
        known ? average + Self.smoothing * (sample - average) : sample
    }
}

struct ReferenceLaunchItemLedger: Sendable, Codable, Hashable {
    static let capacity = 2_000
    static let unreadableMark = "environment unreadable"
    private(set) var known: [String: String] = [:]

    init() {}

    mutating func record(_ notice: SystemNotice) -> Bool {
        let path = notice.path ?? ""
        let unreadable = notice.isEnvironmentUnreadable == true ? "\n\(ReferenceLaunchItemLedger.unreadableMark)" : ""
        let program = path + (notice.insertedLibraries.map { "\n\(LaunchItemEnvironment.variable)=\($0)" } ?? unreadable)
        if known[notice.name] == program { return false }
        if notice.insertedLibraries == nil, notice.isEnvironmentUnreadable != true, let stored = known[notice.name], stored.hasPrefix(path + "\n") {
            known[notice.name] = program
            return false
        }
        if known.count >= Self.capacity, known[notice.name] == nil { known.removeAll() }
        known[notice.name] = program
        return true
    }
}

struct ReferenceFailedLoginTally: Sendable {
    static let window: TimeInterval = 600
    static let warningCount = 5
    private static let capacity = 256
    private var failures: [String: [(at: Date, count: Int)]] = [:]

    init() {}

    mutating func record(_ notice: SystemNotice) -> Int {
        let from = notice.address ?? ""
        let start = notice.at.addingTimeInterval(-Self.window)
        if failures.count >= Self.capacity { failures = failures.filter { ($0.value.last?.at ?? .distantPast) > start } }
        if failures.count >= Self.capacity { failures.removeAll() }
        var recent = (failures[from] ?? []).filter { $0.at > start }
        recent.append((notice.at, notice.count))
        failures[from] = Array(recent.suffix(Self.capacity))
        return recent.reduce(0) { $0 + $1.count }
    }
}

func referenceSeverity(of notice: SystemNotice, failures: Int) -> AlertSeverity {
    switch notice.kind {
    case .launchItem: return notice.isManaged && notice.insertedLibraries == nil && notice.isEnvironmentUnreadable != true ? .info : .warning
    case .remoteLogin, .screenSharing:
        guard notice.succeeded else { return failures >= ReferenceFailedLoginTally.warningCount ? .warning : .info }
        return notice.address.flatMap(IPAddress.init).map { $0.isLocalNetwork || $0.isLoopback } ?? false ? .info : .warning
    case .malware: return .critical
    case .gatekeeperOverride, .signatureInvalid: return .warning
    case .permission: return notice.isManaged ? .warning : .info
    case .profile: return notice.isManaged ? .info : .warning
    }
}

extension SelfIntegrity {
    static func referenceDecide(_ inputs: Inputs) -> Outcome {
        guard let team = inputs.appTeamID, !team.isEmpty else {
            return .skipped(stored("Self check skipped: this build has no team identifier (development build)"))
        }
        var problems: [Problem] = []
        if case .invalid(let why) = inputs.app { problems.append(.appSignature(why)) }
        if let filter = inputs.filter {
            if case .invalid(let why) = filter { problems.append(.filterSignature(why)) }
            if inputs.filterTeamID != team { problems.append(.teamMismatch(app: team, filter: inputs.filterTeamID)) }
        }
        if let running = inputs.runningFilterVersion {
            let expected = inputs.embeddedFilterVersion ?? inputs.appVersion
            if running != expected { problems.append(.versionMismatch(running: running, expected: expected)) }
        }
        return problems.isEmpty ? .passed : .failed(problems)
    }
}
