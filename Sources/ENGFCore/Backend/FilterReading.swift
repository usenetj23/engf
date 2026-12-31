import ENGFRust
import Foundation

final class FilterReading: @unchecked Sendable {
    let update: OpaquePointer

    enum Refusal: UInt8, Error { case tooLarge = 1, unread }

    init(_ bytes: Data, isSaved: Bool, boot: Date = Date(timeIntervalSinceReferenceDate: 0)) throws {
        var refusal: UInt8 = 0
        let read = bytes.withUnsafeBytes { engf_filter_read($0.bindMemory(to: UInt8.self).baseAddress, $0.count, isSaved, boot.timeIntervalSinceReferenceDate, &refusal) }
        guard let read else { throw Refusal(rawValue: refusal) ?? .unread }
        update = read
    }

    deinit { engf_filter_free(update) }


    struct Now {
        var isOutsideVPN = false, isUnknownNetwork = false, isStrict = false
        var kinds: Set<NetworkInterface.Kind>?
        var managed: ManagedSettings?

        var bytes: [UInt8] {
            var w = RuleWire()
            w.flag(isOutsideVPN); w.flag(isUnknownNetwork)
            w.optional(kinds) { $0.byte($1.reduce(0) { $0 | 1 << $1.wireCode }) }
            w.flag(isStrict)
            w.optional(managed) { w, managed in
                w.optional(managed.mode) { $0.byte(UInt8(OperatingMode.allCases.firstIndex(of: $1)!)) }
                w.flag(managed.enforces)
                w.list(managed.engineRules) { w, rule in
                    var written = RuleWire()
                    written.rule(rule, RulePlaces())
                    w.identifier(rule.id); w.raw(written.bytes)
                }
            }
            return w.bytes
        }

        func inForce(_ configuration: FilterConfiguration) -> FilterConfiguration {
            var changed: FilterConfiguration
            if isStrict {
                let bare = FilterConfiguration(filterEnabled: configuration.filterEnabled, pause: configuration.pause, lockdown: configuration.lockdown, monitorOnly: configuration.monitorOnly)
                changed = ManagedSettings.applying(managed, to: bare)
            } else {
                changed = ManagedSettings.applying(managed, to: configuration.inForce(vpnCarriesTraffic: !isOutsideVPN, trustingProfile: !isUnknownNetwork))
            }
            changed.activeInterfaceKinds = kinds
            return changed
        }
    }

    enum Part: UInt8 { case rules, routes, expressions }

    func block(_ part: Part, _ now: Now) -> [UInt8] {
        let now = now.bytes
        return WireReader.filled(room: 4096) { engf_filter_block(update, part.rawValue, now, now.count, $0, $1) }
    }

    func expressions(_ now: Now) -> [String] {
        var reader = WireReader(block(.expressions, now))
        return reader.list { $0.text() } ?? []
    }

    func member(_ name: String) -> Data? {
        let name = Array(name.utf8), found = WireReader.filled(room: 256) { engf_filter_member(update, name, name.count, $0, $1) }
        return found.isEmpty ? nil : Data(found)
    }

    var narrowed: [Int] {
        let count = engf_filter_narrowed(update, nil, 0)
        return [UInt32](unsafeUninitializedCapacity: count) { $1 = min(count, engf_filter_narrowed(update, $0.baseAddress, count)) }.map(Int.init)
    }

    func holdBackUnknown(in configuration: inout FilterConfiguration) {
        for place in narrowed where configuration.rules.indices.contains(place) {
            configuration.rules[place].hasUnknownCondition = true
            configuration.rules[place] = configuration.rules[place].understood
        }
    }


    struct Problem {
        let kind: UInt8, holdsBack: Bool, place: Int, numbers: (Int64, Int64)
        let fault: (kind: UInt8, one: Int64, other: Int64, text: String)?
    }

    enum Checked: UInt8 { case taken, heldBack, notChecked }

    func check() -> Checked {
        let usable = WireReader.texts(WireReader.filled { engf_filter_expressions(update, $0, $1) }).map { HostRegex.isValid($0) ? 1 : 0 as UInt8 }
        return Checked(rawValue: engf_filter_check(update, usable, usable.count)) ?? .notChecked
    }

    var foundProblems: [Problem]? {
        var reader = WireReader(WireReader.filled { engf_filter_problems(update, $0, $1) })
        let found = reader.list { r -> Problem? in
            guard let kind = r.number(UInt8.self), let holdsBack = r.flag(), let place = r.number(UInt32.self), let one = r.number(Int64.self), let other = r.number(Int64.self), let hasFault = r.flag() else { return nil }
            guard hasFault else { return Problem(kind: kind, holdsBack: holdsBack, place: Int(place), numbers: (one, other), fault: nil) }
            guard let fault = r.number(UInt8.self), let first = r.number(Int64.self), let second = r.number(Int64.self), let text = r.text() else { return nil }
            return Problem(kind: kind, holdsBack: holdsBack, place: Int(place), numbers: (one, other), fault: (fault, first, second, text))
        }
        return reader.isAtEnd ? found : nil
    }


    func entries(at place: Int) -> BlocklistEntries? { engf_filter_entries(update, place).map { BlocklistEntries(texts: TextList(taking: $0)) } }

    func hasEntries(_ entries: BlocklistEntries, at place: Int) -> Bool {
        guard let names = engf_filter_entries(update, place) else { return false }
        defer { engf_names_free(names) }
        guard let texts = entries.texts else { return engf_names_count(names) == 0 }
        return texts.withHandle { engf_names_equal(names, $0) }
    }

    final class Contents {
        let contents = engf_contents_new()
        deinit { engf_contents_free(contents) }

        enum Filled: UInt8 { case whole, incomplete, refused }
        func fill(_ form: FilterReading) -> Filled { Filled(rawValue: engf_contents_fill(contents, form.update)) ?? .refused }

        func add(_ file: Data) -> Bool { file.withUnsafeBytes { engf_contents_add(contents, $0.bindMemory(to: UInt8.self).baseAddress, $0.count) } }
        func clear() { engf_contents_clear(contents) }

        func wrote(_ id: UUID, _ updatedAt: Double) { withUnsafeBytes(of: id.uuid) { engf_contents_written(contents, $0.bindMemory(to: UInt8.self).baseAddress, updatedAt) } }

        var changes: (unwritten: [UUID: Double], gone: Set<UUID>, missing: Set<UUID>)? {
            var reader = WireReader(WireReader.filled { engf_contents_changes(contents, $0, $1) })
            guard let new = reader.list({ r in r.id().flatMap { id in r.real().map { (id, $0) } } }), let gone = reader.list({ $0.id() }), let missing = reader.list({ $0.id() }), reader.isAtEnd else { return nil }
            return (Dictionary(new) { $1 }, Set(gone), Set(missing))
        }

        func file(_ id: UUID) -> Data? {
            let bytes = withUnsafeBytes(of: id.uuid) { id in WireReader.filled { engf_contents_file(contents, id.bindMemory(to: UInt8.self).baseAddress, $0, $1) } }
            return bytes.isEmpty ? nil : Data(bytes)
        }
    }
}
