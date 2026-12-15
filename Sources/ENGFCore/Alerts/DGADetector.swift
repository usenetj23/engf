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
    public static let minLabelLength = 10
    public static let entropyThreshold = 3.0
    static let minVowelRatio = 0.2
    static let longConsonantRun = 6
    static let scarceVowelRatio = 0.3
    static let digitRatioLimit = 0.2

    private static let vowels: Set<Character> = ["a", "e", "i", "o", "u", "y"]

    static let knownGoodParents: Set<String> = [
        "amazonaws", "azure", "cloudfront", "akamaized", "akamai", "akamaihd", "fastly",
        "cloudflare", "googleusercontent", "fbcdn", "edgesuite", "edgekey", "azurewebsites",
    ]

    static let tenantSuffixes: [String] = [
        "workers.dev", "pages.dev", "github.io", "appspot.com", "netlify.app", "vercel.app", "herokuapp.com",
        "web.app", "firebaseapp.com",
    ]

    public static func score(host: String) -> DGAReport? {
        let name = DomainName.normalize(host)
        guard name.contains("."), !name.contains(":"), IPAddress(name) == nil else { return nil }
        let labels = name.split(separator: ".", omittingEmptySubsequences: true)
        guard labels.count >= 2 else { return nil }
        if labels.allSatisfy({ $0.allSatisfy(\.isNumber) }) { return nil }

        let label: String
        if let suffix = tenantSuffixes.first(where: { name.hasSuffix("." + $0) }) {
            guard let tenant = name.dropLast(suffix.count + 1).split(separator: ".").last else { return nil }
            label = String(tenant)
        } else {
            guard !SharedInfrastructure.isCloudEdgeHost(name) else { return nil }
            let registrable = DomainName.baseDomain(of: name)
            guard registrable.contains("."), let first = registrable.split(separator: ".").first else { return nil }
            label = String(first)
        }
        guard label.count >= minLabelLength, !knownGoodParents.contains(label), isScorable(label) else { return nil }

        let entropy = shannonEntropy(of: label)
        guard entropy >= entropyThreshold else { return nil }
        let letters = label.filter(\.isLetter)
        let vowelRatio = letters.isEmpty ? 0 : Double(letters.filter { vowels.contains($0) }.count) / Double(letters.count)
        let digitRatio = Double(label.filter(\.isNumber).count) / Double(label.count)
        let run = longestConsonantRun(of: label)
        let segments = label.split { !$0.isLetter }.count

        var reasons: [String] = []
        if letters.count >= 6, vowelRatio < minVowelRatio { reasons.append("almost no vowels") }
        if run >= longConsonantRun, vowelRatio < scarceVowelRatio { reasons.append("\(run)-consonant run") }
        if digitRatio > digitRatioLimit, segments >= 3 { reasons.append("letters and digits interleaved") }
        guard !reasons.isEmpty else { return nil }
        reasons.insert(String(format: "entropy %.1f bits/char", entropy), at: 0)
        return DGAReport(label: label, domain: name, entropy: (entropy * 100).rounded() / 100, reasons: reasons)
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
            if ch.isLetter && !vowels.contains(ch) { run += 1; best = max(best, run) } else { run = 0 }
        }
        return best
    }
}
