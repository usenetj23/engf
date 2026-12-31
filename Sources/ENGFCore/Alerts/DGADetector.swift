import Foundation

public struct DGAReport: Sendable, Hashable {
    public let label: String
    public let domain: String
    public let entropy: Double
    public let reasons: [String]

    public init(label: String, domain: String, entropy: Double, reasons: [String]) {
        self.label = label; self.domain = domain; self.entropy = entropy; self.reasons = reasons
    }
}

public enum DGADetector {
    public static func score(host: String) -> DGAReport? {
        let name = DomainName.normalize(host)
        guard let found = AlertCore.generated(name) else { return nil }
        var reasons = [stored("entropy \(String(format: "%.1f", found.entropy)) bits/char")]
        if found.signs & 1 != 0 { reasons.append(stored("almost no vowels")) }
        if found.signs & 2 != 0 { reasons.append(stored("\(String(found.run))-consonant run")) }
        if found.signs & 4 != 0 { reasons.append(stored("letters and digits interleaved")) }
        return DGAReport(label: found.label, domain: name, entropy: (found.entropy * 100).rounded() / 100, reasons: reasons)
    }
}
