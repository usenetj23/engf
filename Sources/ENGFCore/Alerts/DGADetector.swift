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
    public static let minLabelLength = 6
    public static let entropyThreshold = 3.4
    public static let highEntropyThreshold = 4.0
    public static let unrepeatingEntropyFloor = 3.2

    private static let vowels: Set<Character> = ["a", "e", "i", "o", "u"]

    static let knownGoodParents: Set<String> = [
        "amazonaws", "azure", "cloudfront", "akamaized", "akamai", "akamaihd", "fastly",
        "cloudflare", "googleusercontent", "fbcdn", "edgesuite", "edgekey", "azurewebsites",
    ]

    public static func score(host: String) -> DGAReport? {
        let name = DomainName.normalize(host)
        guard name.contains("."), !name.contains(":"), IPAddress(name) == nil else { return nil }
        let labels = name.split(separator: ".", omittingEmptySubsequences: true).map(String.init)
        guard labels.count >= 2 else { return nil }
        if labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy(\.isNumber) }) { return nil }

        var best: (report: DGAReport, confidence: Double)?
        for index in 0 ..< labels.count - 1 {
            let label = labels[index]
            guard label.count >= minLabelLength, !knownGoodParents.contains(label) else { continue }
            if knownGoodParents.contains(labels[index + 1]) { continue }
            guard isScorable(label) else { continue }

            let entropy = shannonEntropy(of: label)
            let vowelRatio = Double(label.filter { vowels.contains($0) }.count) / Double(label.count)
            let digitRatio = Double(label.filter(\.isNumber).count) / Double(label.count)
            let run = longestConsonantRun(of: label)
            let unrepeating = Set(label).count == label.count

            var reasons: [String] = []
            if vowelRatio < 0.15 { reasons.append("almost no vowels") }
            if run >= 5 { reasons.append("\(run)-consonant run") }
            if digitRatio > 0.2 { reasons.append("digit-heavy") }
            if labels.count >= 4 { reasons.append("deeply nested") }

            var confidence = 0.0
            if entropy >= highEntropyThreshold {
                confidence = 1.0
            } else if entropy >= entropyThreshold, !reasons.isEmpty {
                confidence = 0.7
            } else if entropy >= unrepeatingEntropyFloor, unrepeating, vowelRatio < 0.15 {
                confidence = 0.7
                reasons.append("no repeated characters")
            } else {
                continue
            }
            if label.count >= 20 { confidence = min(1.0, confidence + 0.1) }
            reasons.insert(String(format: "entropy %.1f bits/char", entropy), at: 0)

            let rounded = (entropy * 100).rounded() / 100
            let report = DGAReport(label: label, domain: name, entropy: rounded, reasons: reasons)
            if best == nil || confidence > best!.confidence
                || (confidence == best!.confidence && rounded > best!.report.entropy) {
                best = (report, confidence)
            }
        }
        return best?.report
    }

    static func isScorable(_ label: String) -> Bool {
        guard !label.hasPrefix("xn--") else { return false }
        return label.unicodeScalars.allSatisfy { scalar in
            (CharacterSet.alphanumerics.contains(scalar) && scalar.isASCII) || scalar == "-"
        }
    }

    static func shannonEntropy(of label: String) -> Double {
        guard !label.isEmpty else { return 0 }
        var counts: [Character: Int] = [:]
        for ch in label { counts[ch, default: 0] += 1 }
        let n = Double(label.count)
        return counts.values.reduce(0) { total, count in
            let p = Double(count) / n
            return total - p * log2(p)
        }
    }

    static func longestConsonantRun(of label: String) -> Int {
        var best = 0, run = 0
        for ch in label {
            if vowels.contains(ch) { run = 0 } else { run += 1; best = max(best, run) }
        }
        return best
    }
}
