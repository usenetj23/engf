import Foundation


public struct AuditRecommendation: Sendable, Codable, Hashable {
    public enum Level: String, Sendable, Codable, Hashable { case high, medium, low }
    public var level: Level
    public var text: String
}

public struct AuditLine: Sendable, Codable, Hashable, Identifiable {
    public var id: String
    public var title: String
    public var detail: String
    public var points: Double
    public var maxPoints: Double
    public var rule: String
    public var examples: [String]

    public init(id: String, title: String, detail: String, points: Double, maxPoints: Double = 0, rule: String, examples: [String] = []) {
        self.id = id; self.title = title; self.detail = detail; self.points = points; self.maxPoints = maxPoints
        self.rule = rule; self.examples = examples
    }
}

public struct AnyServerRule: Sendable, Codable, Hashable, Identifiable {
    public var id: UUID
    public var title: String
    public var weight: Double
    public var reason: String
}

public struct SecurityAudit: Sendable, Codable, Hashable {
    public var score: Int
    public var postureScore: Int
    public var findingsScore: Int
    public var posture: [AuditLine]
    public var findings: [AuditLine]
    public var anyServerRules: [AnyServerRule]
    public var critical: Int
    public var warning: Int
    public var blockedFindings: Int
    public var alertCounts: [SecurityAlertKind: Int]
    public var highRiskHosts: [String]
    public var unresolvedHosts: [String]
    public var cleartextCount: Int
    public var dnsTunnelCount: Int
    public var threatHitCount: Int
    public var activeRules: Int
    public var blockedAttempts: Int
    public var recommendations: [AuditRecommendation]
}
