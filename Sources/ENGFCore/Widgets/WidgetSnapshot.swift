import Foundation

public struct WidgetSnapshot: Sendable, Codable, Hashable {
    public static let currentVersion = 1
    public static let maximumApps = 5
    public static let maximumHistory = 60
    public static let maximumHistoryAge: TimeInterval = 3_600
    static let maximumTextLength = 80

    public struct RatePoint: Sendable, Codable, Hashable {
        public var at: Date
        public var bytesIn: UInt64
        public var bytesOut: UInt64
        public init(at: Date, bytesIn: UInt64, bytesOut: UInt64) { self.at = at; self.bytesIn = bytesIn; self.bytesOut = bytesOut }
        public var total: UInt64 { bytesIn &+ bytesOut }
    }

    public struct AppUse: Sendable, Codable, Hashable {
        public var name: String
        public var bytes: UInt64
        public init(name: String, bytes: UInt64) { self.name = name; self.bytes = bytes }
    }

    public struct Finding: Sendable, Codable, Hashable {
        public var title: String
        public var at: Date
        public init(title: String, at: Date) { self.title = title; self.at = at }
    }

    public var version: Int
    public var writtenAt: Date
    public var statusText: String
    public var isFilterActive: Bool
    public var modeTitle: String
    public var lockdown: Bool
    public var profileName: String?
    public var isContentHidden: Bool
    public var deniedLast24h: Int?
    public var rate: RatePoint?
    public var history: [RatePoint]
    public var topApps: [AppUse]
    public var finding: Finding?
    public var actionToken: String?
    public var language: String?

    public init(writtenAt: Date, statusText: String, isFilterActive: Bool, modeTitle: String, lockdown: Bool, profileName: String?,
                isContentHidden: Bool, deniedLast24h: Int?, rate: RatePoint? = nil, history: [RatePoint] = [],
                topApps: [AppUse] = [], finding: Finding? = nil) {
        self.version = Self.currentVersion
        self.writtenAt = writtenAt; self.statusText = statusText; self.isFilterActive = isFilterActive; self.modeTitle = modeTitle
        self.lockdown = lockdown; self.profileName = profileName; self.isContentHidden = isContentHidden
        self.deniedLast24h = deniedLast24h; self.rate = rate; self.history = history; self.topApps = topApps; self.finding = finding
        self = sanitized()
    }

    public func sanitized() -> WidgetSnapshot {
        var copy = self
        copy.statusText = Self.clip(statusText)
        copy.modeTitle = Self.clip(modeTitle)
        copy.profileName = profileName.map(Self.clip)
        copy.topApps = topApps.prefix(Self.maximumApps).map { AppUse(name: Self.clip($0.name), bytes: $0.bytes) }
        copy.finding = finding.map { Finding(title: Self.clip($0.title), at: $0.at) }
        copy.history = Array(history.sorted { $0.at < $1.at }.suffix(Self.maximumHistory))
        copy.language = language.map(Self.clip)
        copy.actionToken = actionToken.flatMap { WidgetLink.isWellFormed($0) ? $0 : nil }
        return copy
    }

    public static func history(_ existing: [RatePoint], adding point: RatePoint?, now: Date) -> [RatePoint] {
        let kept = (existing + (point.map { [$0] } ?? []))
            .filter { $0.at <= now.addingTimeInterval(60) && now.timeIntervalSince($0.at) <= maximumHistoryAge }
            .sorted { $0.at < $1.at }
        return Array(kept.suffix(maximumHistory))
    }

    private static func clip(_ text: String) -> String {
        text.count > maximumTextLength ? String(text.prefix(maximumTextLength)) : text
    }
}

public enum WidgetSnapshotCodec {
    public static let maximumBytes = 64 * 1024

    public static func encode(_ snapshot: WidgetSnapshot) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .iso8601
        encoder.outputFormatting = [.sortedKeys]
        return try encoder.encode(snapshot.sanitized())
    }

    public static func decode(_ data: Data) -> WidgetSnapshot? {
        guard data.count <= maximumBytes else { return nil }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        guard let snapshot = try? decoder.decode(WidgetSnapshot.self, from: data), snapshot.version == WidgetSnapshot.currentVersion else { return nil }
        return snapshot.sanitized()
    }
}
