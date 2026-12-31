import Foundation
import ENGFCore

enum ControlRestoreReview {
    struct CannotName: Error {}

    private static let icon: Set = ["letter", "tileHex"]
    static let harmlessValues: Set<String> = [StoreKey.logFilters, StoreKey.appleServicesOffered, StoreKey.trackerListOffered]

    static func object(_ model: some Encodable) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: JSONEncoder().encode(model)) as? [String: Any] ?? [:]
    }

    static func model<Model: Decodable>(_ type: Model.Type, _ json: [String: Any]) -> Model? {
        (try? JSONSerialization.data(withJSONObject: json)).flatMap { try? JSONDecoder().decode(type, from: $0) }
    }

    static func fields<Model: Encodable & Equatable>(_ old: Model, _ new: Model, _ kind: RestoreDifference.Kind) throws -> [String] {
        guard old != new else { return [] }
        guard let found = RestoreDifference.fields(kind, try JSONEncoder().encode(old), try JSONEncoder().encode(new)) else { throw CannotName() }
        return found
    }

    static func isSame(_ a: Any?, _ b: Any?) -> Bool {
        switch (a, b) {
        case (nil, nil): true
        case (let a?, let b?): (a as AnyObject).isEqual(b)
        default: false
        }
    }

    static func line(_ field: String, _ old: Any?, _ new: Any?) throws -> [String] {
        if old is [String: Any] || new is [String: Any] {
            let before = old as? [String: Any] ?? [:], after = new as? [String: Any] ?? [:]
            return try Set(before.keys).union(after.keys).sorted().filter { !isSame(before[$0], after[$0]) }.flatMap { try line("\(field).\($0)", before[$0], after[$0]) }
        }
        let texts = try [old, new].map(text)
        guard texts[0] != texts[1], AppModel.controlPlain(field, limit: shownLength) == field else { throw CannotName() }
        return ["\(field): \(tr("Now:")) \(texts[0]), \(tr("Then:")) \(texts[1])"]
    }

    private static let shownLength = 120

    private static func text(_ value: Any?) throws -> String {
        guard let value, !(value is NSNull) else { return tr("Empty") }
        if let list = value as? [Any] {
            return list.isEmpty ? tr("Empty") : try list.map(text).sorted().joined(separator: ", ")
        }
        if let string = value as? String {
            guard UUID(uuidString: string) == nil, AppModel.controlPlain(string, limit: shownLength) == string else { throw CannotName() }
            return tr("“\(string)”")
        }
        guard !(value is [String: Any]), let data = try? JSONSerialization.data(withJSONObject: value, options: [.fragmentsAllowed, .withoutEscapingSlashes]),
              case let shown = String(decoding: data, as: UTF8.self), shown.count <= shownLength else { throw CannotName() }
        return shown
    }

    static func untold<Model: Codable & Equatable>(_ old: Model?, _ new: Model, _ kind: RestoreDifference.Kind, _ render: (Model) -> [String]) throws -> [String] {
        let after = try object(new), before = try old.map(object), text = render(new)
        let harmless = RestoreDifference.harmless(kind)
        func isHarmless(_ key: String, _ depth: Int) -> Bool { icon.contains(key) || depth == 0 && harmless.contains(key) }
        var found: [String: (Any?, Any?)] = [:]
        func look(_ path: [Step], _ value: Any, _ was: Any?) {
            if let last = path.last {
                if case .key(let key) = last, isHarmless(key, path.count - 1) { return }
                for other in was.map({ [Optional($0)] }) ?? [nil] where !Self.isSame(other, value) {
                    guard let changed = model(Model.self, Self.replacing(after, path[...], with: other) as? [String: Any] ?? [:]), changed != new, render(changed) == text else { continue }
                    found[path.map(\.name).joined(separator: ".")] = (other, value)
                }
            }
            if let object = value as? [String: Any] {
                let old = was as? [String: Any]
                for (key, inner) in object { look(path + [.key(key)], inner, old?[key]) }
                for (key, inner) in old ?? [:] where object[key] == nil && !isHarmless(key, path.count) {
                    guard let changed = model(Model.self, Self.replacing(after, (path + [.key(key)])[...], with: inner) as? [String: Any] ?? [:]), changed != new, render(changed) == text else { continue }
                    found[(path + [.key(key)]).map(\.name).joined(separator: ".")] = (inner, nil)
                }
            } else if let list = value as? [Any] {
                let old = was as? [Any]
                for (index, inner) in list.enumerated() { look(path + [.index(index)], inner, old.flatMap { $0.indices.contains(index) ? $0[index] : nil }) }
            }
        }
        look([], after, before)
        return try found.keys.sorted().filter { path in !found.keys.contains { $0.hasPrefix(path + ".") } }.flatMap { try line($0, found[$0]?.0, found[$0]?.1) }
    }

    private enum Step {
        case key(String), index(Int)
        var name: String { switch self { case .key(let key): key; case .index(let index): String(index) } }
    }

    private static func replacing(_ json: Any, _ path: ArraySlice<Step>, with value: Any?) -> Any {
        guard let first = path.first else { return value ?? json }
        let rest = path.dropFirst()
        switch (first, json) {
        case (.key(let key), var object as [String: Any]):
            object[key] = rest.isEmpty ? value : replacing(object[key] ?? [:], rest, with: value)
            return object
        case (.index(let index), var list as [Any]):
            if rest.isEmpty, value == nil { list.remove(at: index) } else { list[index] = replacing(list[index], rest, with: value) }
            return list
        default: return json
        }
    }
}
