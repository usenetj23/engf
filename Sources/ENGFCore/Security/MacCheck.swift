import Foundation

public struct MacCheck: Sendable, Equatable {
    public static let shownCheckupIDs: [String] = ["sip", "filevault", "gatekeeper", "updates", "wifi"]

    public var exposure: [MacExposureItem]
    public var system: [SecurityCheckItem]
    public var checkedAt: Date

    public init(exposure: [MacExposureItem], checkup: SecurityCheckupReport, checkedAt: Date) {
        self.exposure = exposure
        self.system = Self.shownCheckupIDs.compactMap { id in checkup.items.first { $0.id == id } }
        self.checkedAt = checkedAt
    }

    public static func needsAttention(_ item: SecurityCheckItem) -> Bool {
        item.status == .fail || (item.status == .warn && item.severity >= .medium)
    }

    public var attentionCount: Int {
        exposure.filter(\.needsAttention).count + system.filter(Self.needsAttention).count
    }
}
