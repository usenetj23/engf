import Foundation
@testable import ENGFCore

struct FilterComparison: Equatable {
    private(set) var differences: [String: Int] = [:]

    var kinds: [String] { differences.keys.sorted() }
    var summary: String { differences.isEmpty ? "same" : "different: " + kinds.map { "\($0) \(differences[$0, default: 0])" }.joined(separator: ", ") }

    enum Failure: Error { case notEncoded, notDecoded }

    init(_ sent: FilterConfiguration, altering: (Data) -> Data = { $0 }) throws {
        var shipping = BlocklistShipping()
        let update = shipping.update(for: sent)
        guard let bytes = FilterIPC.encode(update), let plain = FilterIPC.encode(update.configuration) else { throw Failure.notEncoded }
        guard var swift = FilterIPC.decode(FilterConfiguration.self, from: plain) else { throw Failure.notDecoded }
        guard let reading = try? FilterReading(altering(bytes), isSaved: false) else { note("reading", 1); return }

        let problems = ConfigurationValidator.check(swift), isHeldBack = problems.contains(where: \.holdsBack)
        let checked = reading.check()
        let found = reading.foundProblems?.map(\.holdsBack)
        if found != problems.map(\.holdsBack) || checked != (isHeldBack ? .heldBack : .taken) { note("problems", abs((found?.count ?? 0) - problems.count) + 1) }
        note("members", Self.otherMembers(plain, reading))
        guard checked == .taken, !isHeldBack else { return }

        guard FilterReading.Contents().fill(reading) == .whole else { note("lists", 1); return }
        for (place, list) in sent.blocklists.enumerated() {
            swift.blocklists[place].entries = list.entries
            if !reading.hasEntries(list.entries, at: place) { note("lists", 1) }
        }
        for now in Self.states(swift) {
            let blocks = FilterReading.swiftBlocks(now.inForce(swift), isStrict: now.isStrict)
            if reading.block(.rules, now) != blocks.rules { note("rules", 1) }
            if reading.block(.routes, now) != blocks.routes { note("routes", 1) }
        }
    }

    private mutating func note(_ kind: String, _ count: Int) { if count > 0 { differences[kind, default: 0] += count } }

    static func states(_ configuration: FilterConfiguration) -> [FilterReading.Now] {
        [(false, false, false), (true, false, false), (false, true, false), (true, true, false), (false, false, true)].map { isOutside, isUnknown, isStrict in
            FilterReading.Now(isOutsideVPN: isOutside, isUnknownNetwork: isUnknown, isStrict: isStrict, kinds: configuration.activeInterfaceKinds)
        }
    }

    private static func otherMembers(_ plain: Data, _ reading: FilterReading) -> Int {
        guard let members = try? JSONSerialization.jsonObject(with: plain) as? [String: Any] else { return 1 }
        return members.count { name, value in
            let other = reading.member(name).flatMap { try? JSONSerialization.jsonObject(with: $0, options: .fragmentsAllowed) }
            return other.map(unordered) != unordered(value)
        }
    }

    private static func unordered(_ value: Any) -> String {
        switch value {
        case let object as [String: Any]: "{" + object.map { "\($0.key.debugDescription):\(unordered($0.value))" }.sorted().joined(separator: ",") + "}"
        case let list as [Any]: "[" + list.map(unordered).sorted().joined(separator: ",") + "]"
        case let text as String: text.debugDescription
        default: "\(value)"
        }
    }
}
