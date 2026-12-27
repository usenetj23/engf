import Foundation

public struct SpeedLimit: Sendable, Codable, Hashable {
    public static let maxRate = 1 << 36

    public var app: AppRef
    public var downBytesPerSecond: Int?
    public var upBytesPerSecond: Int?
    public var includesOtherUDP: Bool

    public init(app: AppRef, downBytesPerSecond: Int? = nil, upBytesPerSecond: Int? = nil, includesOtherUDP: Bool = false) {
        self.app = app
        self.includesOtherUDP = includesOtherUDP
        self.downBytesPerSecond = Self.clean(downBytesPerSecond)
        self.upBytesPerSecond = Self.clean(upBytesPerSecond)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(app: try c.decode(AppRef.self, forKey: .app),
                  downBytesPerSecond: try c.decodeIfPresent(Int.self, forKey: .downBytesPerSecond),
                  upBytesPerSecond: try c.decodeIfPresent(Int.self, forKey: .upBytesPerSecond),
                  includesOtherUDP: try c.decodeIfPresent(Bool.self, forKey: .includesOtherUDP) ?? false)
    }

    private static func clean(_ rate: Int?) -> Int? {
        guard let rate, rate >= 1 else { return nil }
        return min(rate, maxRate)
    }

    public var isActive: Bool { downBytesPerSecond != nil || upBytesPerSecond != nil }

    func covers(_ request: ConnectionRequest) -> Bool {
        switch request.transport {
        case .tcp: return true
        case .quic: break
        case .udp: guard includesOtherUDP else { return false }
        default: return false
        }
        guard !request.onSubnetBroadcast else { return false }
        guard let address = request.ip.flatMap(IPAddress.init) else { return true }
        return !address.isMulticast && !address.isBroadcast
    }

    public var summary: String {
        [downBytesPerSecond.map { "\(Formatting.bytes(UInt64($0)))/s down" }, upBytesPerSecond.map { "\(Formatting.bytes(UInt64($0)))/s up" }]
            .compactMap { $0 }.joined(separator: ", ")
    }
}

public struct AppLimit: Sendable, Codable, Hashable, Identifiable {
    public var appID: String
    public var app: AppRef
    public var dailyBytes: UInt64?
    public var downBytesPerSecond: Int?
    public var upBytesPerSecond: Int?
    public var limitsOtherUDP: Bool
    public var liftedDay: Int?

    public var id: String { appID }

    public init(appID: String, app: AppRef, dailyBytes: UInt64? = nil, downBytesPerSecond: Int? = nil,
                upBytesPerSecond: Int? = nil, limitsOtherUDP: Bool = false, liftedDay: Int? = nil) {
        self.appID = appID; self.app = app; self.dailyBytes = dailyBytes
        self.downBytesPerSecond = downBytesPerSecond; self.upBytesPerSecond = upBytesPerSecond
        self.limitsOtherUDP = limitsOtherUDP; self.liftedDay = liftedDay
    }

    func isLoosened(in file: [AppLimit], beside own: [AppLimit]) -> Bool {
        if let mine = dailyBytes, mine > 0 {
            guard file.contains(where: { $0.appID == appID && $0.app.namesSameProgram(as: app) && $0.hasDailyLimit && ($0.dailyBytes ?? 0) <= mine }) else { return true }
        }
        let mine = speed
        guard mine.isActive else { return false }
        let theirs = file.filter { $0.speed.isActive && ($0.app.namesSameProgram(as: app) || ($0.app.mayNameSameProgram(as: app) && !own.map(\.speed).contains($0.speed))) }
        func rises(_ path: KeyPath<SpeedLimit, Int?>, _ other: SpeedLimit) -> Bool { mine[keyPath: path].map { (other[keyPath: path] ?? .max) > $0 } ?? false }
        return !theirs.contains { $0.app.namesSameProgram(as: app) } || theirs.contains { other in
            rises(\.downBytesPerSecond, other.speed) || rises(\.upBytesPerSecond, other.speed) || (limitsOtherUDP && !other.limitsOtherUDP)
        }
    }

    static func keepingLiftedDays(_ limits: [AppLimit], from local: [AppLimit]) -> [AppLimit] {
        limits.map { limit in
            var kept = limit
            kept.liftedDay = local.first { $0.appID == limit.appID }?.liftedDay
            return kept
        }
    }

    private enum CodingKeys: String, CodingKey { case appID, app, dailyBytes, downBytesPerSecond, upBytesPerSecond, limitsOtherUDP, liftedDay }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        appID = try c.decode(String.self, forKey: .appID)
        app = try c.decode(AppRef.self, forKey: .app)
        dailyBytes = try c.decodeIfPresent(UInt64.self, forKey: .dailyBytes)
        downBytesPerSecond = try c.decodeIfPresent(Int.self, forKey: .downBytesPerSecond)
        upBytesPerSecond = try c.decodeIfPresent(Int.self, forKey: .upBytesPerSecond)
        limitsOtherUDP = try c.decodeIfPresent(Bool.self, forKey: .limitsOtherUDP) ?? false
        liftedDay = try c.decodeIfPresent(Int.self, forKey: .liftedDay)
    }

    public var speed: SpeedLimit {
        SpeedLimit(app: app, downBytesPerSecond: downBytesPerSecond, upBytesPerSecond: upBytesPerSecond, includesOtherUDP: limitsOtherUDP)
    }
    public var hasDailyLimit: Bool { (dailyBytes ?? 0) > 0 }
    public var isEmpty: Bool { !hasDailyLimit && !speed.isActive }
}

public enum DataLimitLevel: Sendable, Hashable {
    case ok, warning, reached
    case lifted
}

public struct DataLimitStatus: Sendable, Hashable, Identifiable {
    public var limit: AppLimit
    public var used: UInt64
    public var level: DataLimitLevel
    public var id: String { limit.appID }
    public var fraction: Double {
        guard let cap = limit.dailyBytes, cap > 0 else { return 0 }
        return Double(used) / Double(cap)
    }
}

public enum DataLimits {
    public static let warningPercents = 50...95
    public static let defaultWarningPercent = 80

    public static func clampedPercent(_ percent: Int) -> Int {
        min(max(percent, warningPercents.lowerBound), warningPercents.upperBound)
    }

    public static func dayStart(_ now: Date, calendar: Calendar = .current) -> Int {
        Int(calendar.startOfDay(for: now).timeIntervalSince1970)
    }

    public static func nextMidnight(after now: Date, calendar: Calendar = .current) -> Date {
        let today = calendar.startOfDay(for: now)
        return calendar.date(byAdding: .day, value: 1, to: today) ?? today.addingTimeInterval(86_400)
    }

    public static func used(appID: String, in ledger: TrafficLedger, now: Date, calendar: Calendar = .current) -> UInt64 {
        let cell = ledger.cell(.day, start: TrafficLedger.bucketStart(now, .day, calendar: calendar), appID: appID)
        return cell.bytesIn &+ cell.bytesOut
    }

    public static func usedByAll(in ledger: TrafficLedger, now: Date, calendar: Calendar = .current) -> UInt64 {
        let today = TrafficLedger.bucketStart(now, .day, calendar: calendar)
        return ledger.sums(.day, from: today, through: today).reduce(0) { $0 &+ $1.cell.bytesIn &+ $1.cell.bytesOut }
    }

    public static func statuses(_ limits: [AppLimit], ledger: TrafficLedger, warningPercent: Int = defaultWarningPercent,
                                now: Date, calendar: Calendar = .current) -> [DataLimitStatus] {
        let today = dayStart(now, calendar: calendar)
        let warn = Double(clampedPercent(warningPercent)) / 100
        return limits.filter(\.hasDailyLimit).map { limit in
            let used = used(appID: limit.appID, in: ledger, now: now, calendar: calendar)
            let cap = Double(limit.dailyBytes ?? 0)
            let level: DataLimitLevel
            if Double(used) >= cap { level = limit.liftedDay == today ? .lifted : .reached }
            else if Double(used) >= cap * warn { level = .warning }
            else { level = .ok }
            return DataLimitStatus(limit: limit, used: used, level: level)
        }
    }

    public static func overLimit(_ limits: [AppLimit], ledger: TrafficLedger, now: Date, calendar: Calendar = .current) -> [AppRef] {
        statuses(limits, ledger: ledger, now: now, calendar: calendar).filter { $0.level == .reached }.map(\.limit.app)
    }
}

private extension AppRef {
    func namesSameProgram(as other: AppRef) -> Bool {
        identifyBy == other.identifyBy && bundleID == other.bundleID && teamID == other.teamID && path == other.path && pinnedHash == other.pinnedHash
    }

    func mayNameSameProgram(as other: AppRef) -> Bool {
        if let bundleID, let otherID = other.bundleID, bundleID == otherID || bundleID.hasPrefix(otherID + ".") { return true }
        return namesSameProgram(as: other) || (path != nil && path == other.path)
    }
}
