import Foundation
@testable import ENGFCore


struct ReferenceAdvisor {
    typealias Signals = ConnectionAdvisor.Signals
    typealias Advice = ConnectionAdvisor.Advice

    private struct Counts { var allow = 0, deny = 0 }
    private let history: [String: Counts]

    private static let threshold = 0.75
    private static let prior = -0.3

    init(rules: [Rule]) {
        var history: [String: Counts] = [:]
        for rule in rules where rule.action != .ask && rule.action != .pass && !rule.name.hasPrefix(ConfigurationUsage.autoBlockNamePrefix) {
            var keys: [String] = []
            if case .app(let ref) = rule.condition.app { keys.append(Self.appKey(bundleID: ref.bundleID, path: ref.path, name: ref.name)) }
            switch rule.condition.server {
            case .host(let h): keys.append("domain:\(DomainName.baseDomain(of: h))")
            case .domain(let d): keys.append("domain:\(DomainName.baseDomain(of: d))")
            case .any, .cidr, .group, .network, .regex, .unsupported: break
            }
            if case .single(let port) = rule.condition.port { keys.append("port:\(port)") }
            for key in keys {
                var counts = history[key] ?? Counts()
                if rule.action == .deny { counts.deny += 1 } else { counts.allow += 1 }
                history[key] = counts
            }
        }
        self.history = history
    }

    private static func appKey(bundleID: String?, path: String?, name: String) -> String {
        "app:\(bundleID ?? path.flatMap { $0.isEmpty ? nil : $0 } ?? name)"
    }

    func advise(_ request: ConnectionRequest, signals: Signals) -> Advice {
        var evidence: [(Double, String)] = []
        func learned(_ key: String, weight: Double, subject: String) {
            guard let c = history[key], c.allow + c.deny > 0, c.allow != c.deny else { return }
            let odds = log(Double(c.deny + 1) / Double(c.allow + 1)) * weight
            evidence.append((odds, c.deny > c.allow ? tr("You denied \(subject) in \(c.deny) rules") : tr("You allowed \(subject) in \(c.allow) rules")))
        }
        if let host = request.host, IPAddress(host) == nil {
            let base = DomainName.baseDomain(of: host)
            learned("domain:\(base)", weight: 2, subject: base)
        }
        learned(Self.appKey(bundleID: request.app.bundleID, path: request.app.path, name: request.app.name), weight: 1, subject: request.app.name)
        learned("port:\(request.port)", weight: 0.25, subject: tr("port \(String(request.port))"))

        switch signals.threat {
        case .malicious: evidence.append((4, tr("The address has a malicious reputation")))
        case .suspicious: evidence.append((2, tr("The address has a suspicious reputation")))
        case .clean, .error, nil: break
        }
        if let tracker = signals.tracker {
            if signals.trackerIsNeeded { evidence.append((-0.5, tr("\(tracker) is a service apps need"))) }
            else { evidence.append((1.7, tr("\(tracker) is a known tracker"))) }
        }
        if signals.looksGenerated { evidence.append((1.5, tr("The host name looks machine generated"))) }
        if !signals.isSigned { evidence.append((1.2, tr("The program is not signed"))) }
        if signals.isSuspiciousPort { evidence.append((1.2, tr("The port is one backdoors have used"))) }

        let score = evidence.reduce(Self.prior) { $0 + $1.0 }
        let deny = 1 / (1 + exp(-score))
        let recommendation: RuleAction? = evidence.isEmpty ? nil
            : deny >= Self.threshold ? .deny : (deny <= 1 - Self.threshold ? .allow : nil)
        let sorted = evidence.sorted { abs($0.0) > abs($1.0) }
        let shared = signals.threatIsShared ? [tr("The address has a bad reputation, but many sites share it")] : []
        return Advice(recommendation: recommendation, confidence: abs(deny - 0.5) * 2, reasons: shared + sorted.map(\.1))
    }
}

enum ReferenceProgramWarning {
    static func of(_ app: AppIdentity, host: String?) -> [ProgramWarning] {
        var found: [ProgramWarning] = []
        if app.path.contains("/AppTranslocation/") {
            found.append(.translocated)
        } else if !app.signing.isVerified, isTemporary(app.path) {
            found.append(.temporaryLocation)
        }
        if app.signing.kind == .unsigned, app.signing.signerName != nil || app.signing.cdhash != nil {
            found.append(app.signing.isReplaced == true ? .replacedWhileRunning : .brokenSignature)
        }
        if app.signing.isDevelopment == true { found.append(.developmentCertificate) }
        if app.path.isEmpty { found.append(.unreadableProgram) }
        if let host, let name = international(host) { found.append(name) }
        return found
    }

    static func unsignedLibraries(_ paths: [String]) -> ProgramWarning? {
        guard let first = paths.first else { return nil }
        return .unsignedLibrary(name: visible(URL(fileURLWithPath: first).lastPathComponent), others: paths.count - 1)
    }

    private static func isTemporary(_ path: String) -> Bool {
        let folders = ["/tmp/", "/private/tmp/", "/private/var/tmp/", "/var/folders/", "/private/var/folders/"]
        return folders.contains { path.hasPrefix($0) } || (path.hasPrefix("/Users/") && path.split(separator: "/").dropFirst(2).first == "Downloads")
    }

    private static func international(_ host: String) -> ProgramWarning? {
        let labels = host.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        var decodedAny = false, mixes = false
        let shown = labels.map { label -> String in
            guard label.lowercased().hasPrefix("xn--"), let decoded = ReferencePunycode.decode(String(label.dropFirst(4))) else { return label }
            decodedAny = true
            mixes = mixes || mixesAlphabets(decoded)
            return visible(decoded)
        }
        return decodedAny ? .internationalName(unicode: shown.joined(separator: "."), ascii: host, mixesAlphabets: mixes) : nil
    }

    private static func visible(_ label: String) -> String {
        String(String.UnicodeScalarView(label.unicodeScalars.map { scalar in
            switch scalar.properties.generalCategory {
            case .control, .format, .lineSeparator, .paragraphSeparator: "\u{FFFD}"
            default: scalar
            }
        }))
    }

    private static func mixesAlphabets(_ label: String) -> Bool {
        var seen = Set<Int>()
        for scalar in label.unicodeScalars where scalar.properties.isAlphabetic {
            switch scalar.value {
            case 0x41...0x24F: seen.insert(0)
            case 0x370...0x3FF: seen.insert(1)
            case 0x400...0x52F: seen.insert(2)
            default: break
            }
        }
        return seen.count > 1
    }
}

enum ReferencePunycode {
    private static let base = 36, tMin = 1, tMax = 26, skew = 38, damp = 700, initialBias = 72, initialN = 128
    private static let maxLabelLength = 63

    static func decode(_ label: String) -> String? {
        let input = Array(label.lowercased().utf8)
        guard !input.isEmpty, input.count <= maxLabelLength, input.allSatisfy({ $0 < 128 }) else { return nil }
        let dash = input.lastIndex(of: UInt8(ascii: "-"))
        var output: [Int] = dash.map { input[..<$0].map(Int.init) } ?? []
        var position = dash.map { $0 + 1 } ?? 0
        guard position < input.count else { return nil }
        var n = initialN, i = 0, bias = initialBias
        while position < input.count {
            let old = i
            var weight = 1, k = base
            while true {
                guard position < input.count, let digit = value(input[position]) else { return nil }
                position += 1
                i += digit * weight
                guard i <= Int(Int32.max) else { return nil }
                let threshold = k <= bias ? tMin : (k >= bias + tMax ? tMax : k - bias)
                if digit < threshold { break }
                weight *= base - threshold
                k += base
                guard weight <= Int(Int32.max) else { return nil }
            }
            let length = output.count + 1
            bias = adapt(i - old, length, first: old == 0)
            n += i / length
            i %= length
            guard n <= 0x10FFFF, length <= maxLabelLength else { return nil }
            output.insert(n, at: i)
            i += 1
        }
        var scalars = String.UnicodeScalarView()
        for code in output {
            guard let scalar = Unicode.Scalar(code) else { return nil }
            scalars.append(scalar)
        }
        return String(scalars)
    }

    private static func value(_ byte: UInt8) -> Int? {
        switch byte {
        case UInt8(ascii: "a")...UInt8(ascii: "z"): Int(byte - UInt8(ascii: "a"))
        case UInt8(ascii: "0")...UInt8(ascii: "9"): Int(byte - UInt8(ascii: "0")) + 26
        default: nil
        }
    }

    private static func adapt(_ delta: Int, _ length: Int, first: Bool) -> Int {
        var delta = first ? delta / damp : delta / 2
        delta += delta / length
        var k = 0
        while delta > ((base - tMin) * tMax) / 2 {
            delta /= base - tMin
            k += base
        }
        return k + (base - tMin + 1) * delta / (delta + skew)
    }
}

struct ReferenceBaseline {
    static let alpha = 0.15
    static let minSamples = 12
    static let zLimit = 4.0
    static let peakDecay = 0.999
    static let peakMargin = 1.5

    var known: TrafficBaseline
    private var mean: Double { get { known.mean } set { known.mean = newValue } }
    private var spread: Double { get { known.spread } set { known.spread = newValue } }
    private var samples: Int { get { known.samples } set { known.samples = newValue } }
    private var peak: Double { get { known.peak } set { known.peak = newValue } }

    mutating func observe(bytes: Double) {
        let d = bytes - mean
        mean += Self.alpha * d
        spread = (1 - Self.alpha) * (spread + Self.alpha * d * d)
        peak = max(peak * Self.peakDecay, bytes)
        samples += 1
    }

    func zScore(bytes: Double) -> Double? {
        guard samples >= Self.minSamples, mean > 0, bytes >= mean else { return nil }
        let sigma = max(sqrt(spread), mean * 0.1)
        return (bytes - mean) / sigma
    }

    func deviation(bytes: Double) -> Double? {
        guard let z = zScore(bytes: bytes), z >= Self.zLimit, bytes > peak * Self.peakMargin else { return nil }
        return z
    }
}

