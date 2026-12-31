import Foundation

struct RuleWire {
    private(set) var bytes: [UInt8] = []

    init(reserving count: Int = 0) { bytes.reserveCapacity(count) }

    mutating func byte(_ value: UInt8) { bytes.append(value) }
    mutating func flag(_ value: Bool) { bytes.append(value ? 1 : 0) }
    mutating func number<N: FixedWidthInteger>(_ value: N) { withUnsafeBytes(of: value.littleEndian) { bytes.append(contentsOf: $0) } }
    mutating func count(_ value: Int) { number(UInt32(clamping: value)) }
    mutating func time(_ value: Date) { number(value.timeIntervalSinceReferenceDate.bitPattern) }
    mutating func raw(_ value: some Collection<UInt8>) { count(value.count); bytes.append(contentsOf: value) }

    mutating func text(_ value: String) {
        raw(Self.composed(value))
    }

    static func composed(_ value: String) -> [UInt8] {
        Array((value.utf8.allSatisfy { $0 < 0x80 } ? value : value.precomposedStringWithCanonicalMapping).utf8)
    }

    mutating func optional<T>(_ value: T?, _ write: (inout RuleWire, T) -> Void) {
        flag(value != nil)
        if let value { write(&self, value) }
    }

    mutating func list<C: Collection>(_ values: C, _ write: (inout RuleWire, C.Element) -> Void) {
        count(values.count)
        for value in values { write(&self, value) }
    }

    mutating func optionalText(_ value: String?) { optional(value) { $0.text($1) } }

    mutating func range(_ range: CIDR) { raw(range.network.bytes); byte(UInt8(clamping: range.prefixLength)) }

    mutating func action(_ action: RuleAction) { byte(action.wireCode) }
}

extension RuleAction {
    var wireCode: UInt8 {
        switch self { case .allow: 0; case .deny: 1; case .ask: 2; case .pass: 3 }
    }

    init?(wireCode: UInt8) {
        guard let action = Self.allCases.first(where: { $0.wireCode == wireCode }) else { return nil }
        self = action
    }
}

extension NetworkInterface.Kind {
    var wireCode: UInt8 {
        switch self { case .wifi: 0; case .ethernet: 1; case .vpn: 2; case .loopback: 3; case .other: 4 }
    }
}

extension TransportMatcher {
    var wireCode: UInt8 {
        switch self { case .any: 0; case .tcp: 1; case .udp: 2; case .icmp: 3 }
    }
}

extension TransportMatcher {
    init?(wireCode: UInt8) {
        guard let matcher = Self.allCases.first(where: { $0.wireCode == wireCode }) else { return nil }
        self = matcher
    }
}

extension TransportProtocol {
    var wireCode: UInt8 {
        switch self { case .tcp: 1; case .udp, .quic: 2; case .icmp: 3 }
    }
}


extension RuleWire {
    mutating func reference(_ ref: AppRef) {
        flag(ref.identifyBy == .path)
        optionalText(ref.bundleID); optionalText(ref.teamID); optionalText(ref.path); optionalText(ref.pinnedHash)
        flag(ref.isSimulator)
        flag(ref.path.map(VersionedPath.isPattern) ?? false)
    }

    private mutating func program(_ app: AppIdentity) {
        optionalText(app.bundleID); text(app.path); optionalText(app.helperBundleID); optionalText(app.containerBundleID)
        optionalText(app.signing.teamID); optionalText(app.signing.cdhash)
        switch app.signing.kind { case .developerID: byte(0); case .appleSystem: byte(1); case .adHoc: byte(2); case .unsigned: byte(3) }
        flag(app.signing.isDevelopment == true); flag(app.isSimulator); flag(app.isSealedSystemProgram)
        optionalText(VersionedPath.pattern(for: app.path))
        optional(app.signing.claimed) { $0.optionalText($1.identifier); $0.optionalText($1.teamID); $0.number($1.status) }
    }

    mutating func app(_ app: AppIdentity) {
        program(app)
        flag(AppleServices.contains(app)); flag(AuditPostureEngine.isSharedSystemHelper(app)); flag(KnownBrowsers.isBrowser(app))
        flag(SharedInfrastructure.isOwnTraffic(app))
        optional(app.userID) { $0.number($1) }
        optional(app.script) { $0.script($1) }
        optional(app.responsible?.identity) { $0.program($1) }
        list(app.ancestors ?? []) { $0.program($1.identity) }
    }

    mutating func script(_ script: ScriptRef) { text(script.path); optionalText(script.sha256); optionalText(script.stamp) }
}
