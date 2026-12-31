import Foundation
import Testing
@testable import ENGFCore

final class RandomSetup {
    private var state: UInt64
    private static let unsaved: [String: Set<String>] = ["Rule": ["isManaged"], "Configuration": ["activeInterfaceKinds"]]

    init(seed: UInt64) { state = seed }

    func number(below limit: Int) -> Int {
        state &+= 0x9E37_79B9_7F4A_7C15
        var z = state
        z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
        z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
        return Int((z ^ (z >> 31)) % UInt64(limit))
    }

    func oneOf<C: RandomAccessCollection>(_ items: C) -> C.Element { items[items.index(items.startIndex, offsetBy: number(below: items.count))] }

    static let texts = ["", "a", "Name", "a/b", "żółw", "e\u{301}", "😀", "\"q\"\\", "line\nnext\ttab\r", "\u{1}\u{8}\u{c}\u{7f}", "\u{2028}", "\u{feff}x", "</script>",
                        "0", "null", " space ", "nul\0end", "Ünïcode Name", String(repeating: "Ab c", count: 60)]
    private static let wholes = [0, 1, -1, 7, 443, 65_535, 1 << 31, 1 << 53, (1 << 53) + 1, .max, .min]
    private static let reals: [Double] = [0, 1, 0.1, 3600, 86_400.5, 1e-5, 0.0001, 1e15, 9_007_199_254_740_992, 1e16, 1.7976931348623157e308, 5e-324, -2.5]
    private static let hosts = ["a.example", "x.y.example.com", "localhost", "xn--bcher-kva.example"]
    private static let ranges = ["10.0.0.0/8", "192.0.2.1", "2001:db8::/32", "::1", "0.0.0.0/0"].compactMap(CIDR.init)
    private static let entries = ["ads.example", "*.track.example", "10.0.0.0/8", "192.0.2.1", "https://a.example/x?y=1", "2001:db8::/32"].compactMap(BlocklistEntry.init)

    func text() -> String { oneOf(Self.texts) }
    func id() -> UUID { UUID(uuid: (byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte(), byte())) }
    private func byte() -> UInt8 { UInt8(number(below: 256)) }
    private func whole<N: FixedWidthInteger>() -> N { number(below: 3) == 0 ? N(clamping: number(below: 100)) : oneOf([N.max, N.min, N(clamping: oneOf(Self.wholes))]) }
    private func real() -> Double { number(below: 2) == 0 ? oneOf(Self.reals) : Double(number(below: 1 << 53)) / Double(1 + number(below: 1 << 40)) }
    private func date() -> Date { Date(timeIntervalSinceReferenceDate: Double(number(below: 1 << 53)) / 9e6 + Double(number(below: 3)) - 1) }

    private(set) var problems: Set<String> = []

    func item<T: Codable & Equatable>(_ type: T.Type) throws -> T {
        let item = try value(type)
        guard problems.isEmpty else { throw Unknown(what: "\(problems.sorted())") }
        guard try JSONDecoder().decode(type, from: JSONEncoder().encode(item)) == item else { throw Unknown(what: "\(type) is not saved as a whole: \(item)") }
        return item
    }

    func item<T: Decodable>(whole type: T.Type) throws -> T {
        let item = try value(type)
        guard problems.isEmpty else { throw Unknown(what: "\(problems.sorted())") }
        return item
    }

    func problem(_ what: String) -> Unknown {
        problems.insert(what)
        return Unknown(what: what)
    }

    func value<T: Decodable>(_ type: T.Type) throws -> T {
        if let optional = type as? any OptionalValue.Type, let value = try optional.random(self) as? T { return value }
        if let known = special(type), let value = known as? T { return value }
        if let cases = type as? any CaseIterable.Type, let value = one(of: cases) as? T { return value }
        if type == FeedAuth.self, let value = FeedAuth(username: try made(FeedAuth.self).username) as? T { return value }
        return try made(type)
    }

    private func made<T: Decodable>(_ type: T.Type) throws -> T {
        let decoder = RandomDecoder(setup: self, name: "\(type)")
        let value = try T(from: decoder)
        let mirror = Mirror(reflecting: value)
        if mirror.displayStyle == .struct, !decoder.asked.isEmpty {
            let missing = Set(mirror.children.compactMap(\.label)).subtracting(decoder.asked).subtracting(Self.unsaved["\(type)"] ?? [])
            if !missing.isEmpty { throw problem("\(type) does not read \(missing.sorted())") }
        }
        return value
    }

    struct Unknown: Error { let what: String }

    private func one<C: CaseIterable>(of type: C.Type) -> Any { oneOf(Array(type.allCases)) }

    private func special(_ type: Any.Type) -> Any? {
        switch type {
        case is Bool.Type: number(below: 2) == 0
        case is String.Type: text()
        case is Int.Type: whole() as Int
        case is UInt16.Type: whole() as UInt16
        case is UInt32.Type: whole() as UInt32
        case is UInt64.Type: whole() as UInt64
        case is Double.Type: real()
        case is UUID.Type: id()
        case is Date.Type: date()
        case is BlocklistEntries.Type: BlocklistEntries((0..<number(below: 4)).map { _ in oneOf(Self.entries) })
        case is NetworkInterface.Kind.Type: interfaceKind()
        case is Data.Type: Data((0..<number(below: 6)).map { _ in byte() })
        case is [String: String].Type: Dictionary((0..<number(below: 4)).map { _ in (text(), text()) }) { $1 }
        case is NetworkSignature.Type: network()
        case is [UUID: UUID].Type: Dictionary((0..<number(below: 4)).map { _ in (id(), id()) }) { $1 }
        case is [UUID: Set<NetworkSignature>].Type: Dictionary((0..<number(below: 4)).map { _ in (id(), Set((0..<number(below: 4)).map { _ in network() })) }) { $1 }
        case is InspectionSettings.Type: inspection()
        case is AlertDecision.ServerScope.Type: oneOf([.host, .domain, .any, .subnet, .localNetwork, .within(oneOf(Self.hosts.filter { $0.contains(".") })), .group(id())] as [AlertDecision.ServerScope])
        case is LaunchAllowance.Kind.Type: oneOf([.program, .file, .stamp] as [LaunchAllowance.Kind])
        case is MenuBarWidgetLayout.Type: MenuBarWidgetLayout((0..<number(below: 5)).map { _ in MenuBarWidget(oneOf(MenuBarFigure.allCases), oneOf([.small, .large])) })
        case is MenuBarSectionLayout.Type:
            MenuBarSectionLayout(items: (0..<number(below: 9)).map { _ in .init(oneOf(MenuBarSection.allCases), isEnabled: number(below: 2) == 0) })
        case is AppMatcher.Type: walk(AppMatcher.any, after)
        case is ServerMatcher.Type: walk(ServerMatcher.any, after)
        case is PortMatcher.Type: walk(PortMatcher.any, after)
        case is InterfaceMatcher.Type: walk(InterfaceMatcher.any, after)
        case is GeoMatcher.Type: walk(GeoMatcher.any, after)
        case is ProcessOwner.Type: walk(ProcessOwner.system, after)
        case is InterfaceActivity.Type: walk(InterfaceActivity.active(.wifi), after)
        case is RuleLifetime.Type: walk(RuleLifetime.forever, after)
        case is RouteTarget.Type: walk(RouteTarget.vpn(serviceID: nil), after)
        case is BlocklistSource.Type: walk(BlocklistSource.builtIn(version: 1), after)
        default: nil
        }
    }

    private func walk<T>(_ first: T, _ after: (T) -> T) -> T { (0..<number(below: 12)).reduce(first) { value, _ in after(value) } }

    private func interfaceKind() -> NetworkInterface.Kind {
        walk(.wifi) { (kind: NetworkInterface.Kind) -> NetworkInterface.Kind in
            switch kind { case .wifi: .ethernet; case .ethernet: .vpn; case .vpn: .loopback; case .loopback: .other; case .other: .wifi }
        }
    }

    func network() -> NetworkSignature {
        let subnet = oneOf(["10.0.0.0/8", "192.0.2.1", "198.51.100.0/24"].compactMap(CIDR.init))
        return NetworkSignature(subnet: subnet, gatewayMAC: (0..<6).map { _ in String(byte(), radix: 16) }.joined(separator: ":"))!
    }

    private func inspection() -> InspectionSettings {
        func isOn() -> Bool { number(below: 2) == 0 }
        return InspectionSettings(identifies: isOn(), detects: isOn(), prevents: isOn(), rules: texts(), dropSIDs: Set((0..<number(below: 4)).map { _ in whole() }), blocksMismatch: isOn(),
                                  keepsEvidence: isOn(), readsTlsPosture: isOn(), exemptApps: (0..<number(below: 3)).map { _ in ref() }, blocksWeakTls: isOn())
    }

    private func ref() -> AppRef { (try? value(AppRef.self)) ?? AppRef(name: "none") }
    private func texts() -> [String] { (0..<number(below: 4)).map { _ in text() } }

    private func after(_ value: AppMatcher) -> AppMatcher {
        switch value {
        case .any: .app(ref()); case .app: .group(id()); case .group: .tag(AppGroup.normalizedTag(text())); case .tag: .appleServices
        case .appleServices: .developer(DeveloperRef(teamID: text(), name: text())); case .developer: .any
        }
    }

    private func after(_ value: ServerMatcher) -> ServerMatcher {
        switch value {
        case .any: .host(oneOf(Self.hosts)); case .host: .domain(oneOf(Self.hosts)); case .domain: .cidr(oneOf(Self.ranges)); case .cidr: .group(id())
        case .group: .network(oneOf(NetworkScope.allCases)); case .network: .regex(text()); case .regex: .unsupported(kind: "later", value: text())
        case .unsupported(_, .some): .unsupported(kind: oneOf(["later", "host"]), value: nil); case .unsupported: .any
        }
    }

    private func after(_ value: PortMatcher) -> PortMatcher {
        switch value { case .any: .single(whole()); case .single: .range(whole(), whole()); case .range: .group(id()); case .group: .any }
    }

    private func after(_ value: InterfaceMatcher) -> InterfaceMatcher {
        switch value { case .any: .kind(interfaceKind()); case .kind: .named(text()); case .named: .any }
    }

    private func after(_ value: GeoMatcher) -> GeoMatcher {
        switch value { case .any: .countries(texts()); case .countries: .except(texts()); case .except: .any }
    }

    private func after(_ value: ProcessOwner) -> ProcessOwner { switch value { case .system: .user(whole()); case .user: .system } }

    private func after(_ value: InterfaceActivity) -> InterfaceActivity {
        switch value { case .active: .inactive(interfaceKind()); case .inactive: .active(interfaceKind()) }
    }

    private func after(_ value: RuleLifetime) -> RuleLifetime {
        switch value {
        case .forever: .untilQuit; case .untilQuit: .untilRestart; case .untilRestart: .untilLogout; case .untilLogout: .until(date()); case .until: .forever
        }
    }

    private func after(_ value: RouteTarget) -> RouteTarget {
        switch value {
        case .vpn(nil): .vpn(serviceID: text()); case .vpn: .interface(name: text()); case .interface: .socks5(host: text(), port: whole())
        case .socks5: .httpConnect(host: text(), port: whole()); case .httpConnect: .profileNetwork(profileID: id())
        case .profileNetwork: .endpoint(host: text(), port: nil); case .endpoint(_, nil): .endpoint(host: text(), port: whole())
        case .endpoint: .unsupported(kind: oneOf(["later", "vpn", ""])); case .unsupported: .vpn(serviceID: nil)
        }
    }

    private func after(_ value: BlocklistSource) -> BlocklistSource {
        switch value {
        case .builtIn: .imported(path: text())
        case .imported: .remote(url: oneOf(["https://a.example/l.txt", "https://b.example/x?a=1&b=%20", "http://192.0.2.1:8080/"].compactMap(URL.init(string:))))
        case .remote: .builtIn(version: whole())
        }
    }
}

private protocol OptionalValue { static func random(_ setup: RandomSetup) throws -> Any }

extension Optional: OptionalValue where Wrapped: Decodable {
    static func random(_ setup: RandomSetup) throws -> Any {
        let value: Wrapped? = setup.number(below: 3) == 0 ? nil : try setup.value(Wrapped.self)
        return value as Any
    }
}

private struct Grabbed: Decodable {
    let decoder: any Decoder
    init(from decoder: any Decoder) { self.decoder = decoder }
}

private final class RandomDecoder: Decoder {
    let setup: RandomSetup, name: String
    var asked: Set<String> = []
    var codingPath: [any CodingKey] { [] }
    var userInfo: [CodingUserInfoKey: Any] { [:] }

    init(setup: RandomSetup, name: String) { self.setup = setup; self.name = name }

    func container<Key: CodingKey>(keyedBy type: Key.Type) throws -> KeyedDecodingContainer<Key> { KeyedDecodingContainer(Keyed<Key>(decoder: self)) }
    func unkeyedContainer() throws -> any UnkeyedDecodingContainer { Items(decoder: self, count: setup.number(below: 4)) }
    func singleValueContainer() throws -> any SingleValueDecodingContainer { throw setup.problem("\(name) needs random values of its own") }

    struct Keyed<Key: CodingKey>: KeyedDecodingContainerProtocol {
        let decoder: RandomDecoder
        var codingPath: [any CodingKey] { [] }
        var allKeys: [Key] { [] }

        private func ask(_ key: Key) { decoder.asked.insert(key.stringValue) }
        func contains(_ key: Key) -> Bool { ask(key); return true }
        func decodeNil(forKey key: Key) throws -> Bool { ask(key); return decoder.setup.number(below: 3) == 0 }
        func decode<T: Decodable>(_ type: T.Type, forKey key: Key) throws -> T { ask(key); return try decoder.setup.value(type) }

        func superDecoder(forKey key: Key) throws -> any Decoder {
            guard key.stringValue == "source" else { throw decoder.setup.problem("\(decoder.name).\(key.stringValue)") }
            ask(key)
            return try JSONDecoder().decode(Grabbed.self, from: JSONEncoder().encode(decoder.setup.value(BlocklistSource.self))).decoder
        }

        func superDecoder() throws -> any Decoder { throw decoder.setup.problem(decoder.name) }
        func nestedUnkeyedContainer(forKey key: Key) throws -> any UnkeyedDecodingContainer { throw decoder.setup.problem(decoder.name) }
        func nestedContainer<Nested: CodingKey>(keyedBy type: Nested.Type, forKey key: Key) throws -> KeyedDecodingContainer<Nested> { throw decoder.setup.problem(decoder.name) }
    }

    struct Items: UnkeyedDecodingContainer {
        let decoder: RandomDecoder
        let count: Int?
        var currentIndex = 0
        var codingPath: [any CodingKey] { [] }
        var isAtEnd: Bool { currentIndex >= count ?? 0 }

        init(decoder: RandomDecoder, count: Int) { self.decoder = decoder; self.count = count }

        mutating func decodeNil() throws -> Bool { false }
        mutating func decode<T: Decodable>(_ type: T.Type) throws -> T { currentIndex += 1; return try decoder.setup.value(type) }
        mutating func superDecoder() throws -> any Decoder { throw decoder.setup.problem(decoder.name) }
        mutating func nestedUnkeyedContainer() throws -> any UnkeyedDecodingContainer { throw decoder.setup.problem(decoder.name) }
        mutating func nestedContainer<Nested: CodingKey>(keyedBy type: Nested.Type) throws -> KeyedDecodingContainer<Nested> { throw decoder.setup.problem(decoder.name) }
    }
}
