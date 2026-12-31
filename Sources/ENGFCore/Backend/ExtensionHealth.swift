import CryptoKit
import Foundation

public struct ExtensionHealth: Equatable, Sendable {
    public enum State: Equatable, Sendable { case notConnected, inSync, drifted, silent }

    public static let silentAfter: TimeInterval = 90

    public var lastSeen: Date?
    public var isInSync = true
    public var hasNoRules = false
    public var resyncs = 0
    public var fault: ConfigurationFault?

    public init() {}

    public func state(now: Date) -> State {
        guard let lastSeen else { return .notConnected }
        if !Due.isRecent(lastSeen, within: Self.silentAfter, now: now) { return .silent }
        return isInSync ? .inSync : .drifted
    }
}

public struct ConfigurationWatch: Sendable {
    private static let settling: TimeInterval = 10
    public static let noRules = "none"

    public private(set) var health = ExtensionHealth()
    private var sentDigest: String?
    private var sentAt = Date.distantPast
    private var refusedDigest: String?

    public init() {}

    public static func digest(of data: Data) -> String {
        SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined()
    }

    public mutating func sent(_ data: Data, at now: Date) {
        sentDigest = Self.digest(of: data)
        sentAt = now
    }

    public mutating func heard(digest: String, at now: Date) -> Bool {
        health.lastSeen = now
        health.hasNoRules = digest == Self.noRules
        guard let sentDigest, digest != sentDigest else {
            health.isInSync = true
            if sentDigest != nil { health.fault = nil; refusedDigest = nil }
            return false
        }
        if sentDigest == refusedDigest {
            health.isInSync = false
            return false
        }
        guard !Due.isRecent(sentAt, within: Self.settling, now: now) else { return false }
        health.isInSync = false
        health.resyncs += 1
        return true
    }

    public mutating func reported(_ fault: ConfigurationFault) {
        health.fault = fault
        if fault.kind.isRefusal, fault.digest == sentDigest { refusedDigest = fault.digest }
    }

    public mutating func lost() {
        health.lastSeen = nil
        health.hasNoRules = false
        health.isInSync = true
    }
}
