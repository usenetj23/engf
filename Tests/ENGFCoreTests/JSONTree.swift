import Foundation

enum Tree {
    case object([(name: String, value: Tree)])
    case list([Tree])
    case atom(String)

    init?(_ data: Data) {
        var rest = Array(data)[...]
        guard let tree = Tree(&rest), rest.isEmpty else { return nil }
        self = tree
    }

    private init?(_ rest: inout ArraySlice<UInt8>) {
        func takes(_ letter: Character) -> Bool {
            guard rest.first == letter.asciiValue else { return false }
            rest.removeFirst()
            return true
        }
        func atom() -> String {
            let before = rest
            if takes("\"") {
                while let letter = rest.first, letter != UInt8(ascii: "\"") { rest = rest.dropFirst(letter == UInt8(ascii: "\\") ? 2 : 1) }
                rest = rest.dropFirst()
            } else {
                rest = rest.drop { !",]}".utf8.contains($0) }
            }
            return String(decoding: before[..<rest.startIndex], as: UTF8.self)
        }
        if takes("{") {
            var members: [(String, Tree)] = []
            while !takes("}") {
                _ = takes(",")
                let name = String(atom().dropFirst().dropLast())
                guard takes(":"), let value = Tree(&rest) else { return nil }
                members.append((name, value))
            }
            self = .object(members)
        } else if takes("[") {
            var items: [Tree] = []
            while !takes("]") {
                _ = takes(",")
                guard let item = Tree(&rest) else { return nil }
                items.append(item)
            }
            self = .list(items)
        } else {
            self = .atom(atom())
            if case .atom("") = self { return nil }
        }
    }

    var text: String {
        switch self {
        case .object(let members): "{" + members.map { "\"\($0.name)\":\($0.value.text)" }.joined(separator: ",") + "}"
        case .list(let items): "[" + items.map(\.text).joined(separator: ",") + "]"
        case .atom(let text): text
        }
    }

    subscript(name: String) -> Tree? {
        if case .object(let members) = self { members.first { $0.name == name }?.value } else { nil }
    }

    func without(_ name: String?) -> Tree {
        if case .object(let members) = self { .object(members.filter { $0.name != name }) } else { self }
    }

    var inOrder: Tree {
        switch self {
        case .atom: return self
        case .list(let items): return .list(items.map(\.inOrder))
        case .object(let members):
            return .object(members.map { name, value in
                guard case .list(let items) = value.inOrder else { return (name, value.inOrder) }
                if SavedFormTests.sets.contains(name) { return (name, .list(items.sorted(by: Tree.isBefore))) }
                guard SavedFormTests.pairs.contains(name) else { return (name, .list(items)) }
                let pairs = stride(from: 0, to: items.count - 1, by: 2).map { (items[$0], items[$0 + 1]) }
                return (name, .list(pairs.sorted { Tree.isBefore($0.0, $1.0) }.flatMap { key, value in
                    if case .list(let items) = value { [key, .list(items.sorted(by: Tree.isBefore))] } else { [key, value] }
                }))
            })
        }
    }

    private static func isBefore(_ a: Tree, _ b: Tree) -> Bool {
        if let a = Int(a.text), let b = Int(b.text) { return a < b }
        func bytes(_ tree: Tree) -> [UInt8] { Array(tree.text.replacingOccurrences(of: "\\/", with: "/").utf8) }
        return bytes(a).lexicographicallyPrecedes(bytes(b))
    }

    func withoutAll(_ name: String) -> Tree {
        switch self {
        case .object(let members): .object(members.filter { $0.name != name }.map { ($0.name, $0.value.withoutAll(name)) })
        case .list(let items): .list(items.map { $0.withoutAll(name) })
        case .atom: self
        }
    }

    func withMoreInItems(_ setup: RandomSetup) -> Tree {
        if case .object(let members) = self { .object(members.map { ($0.name, $0.value.withMore(setup)) }) } else { self }
    }

    func withMore(_ setup: RandomSetup) -> Tree {
        switch self {
        case .object(let members):
            var members = members.map { name, value in
                if SavedFormTests.dictionaries.contains(name) { return (name, value) }
                return (name, SavedFormTests.named.contains(name) ? value.withMoreInItems(setup) : value.withMore(setup))
            }
            let values = ["1.50", "null", "{\"a\":[1,{}]}", "\"\\ud800\"", "\"a\\/b\"", "[]", "true", "1e400"]
            for name in ["A", "later", "zz"] where setup.number(below: 4) == 0 { members.append((name, .atom(setup.oneOf(values)))) }
            return .object(members.sorted { Array($0.0.utf8).lexicographicallyPrecedes(Array($1.0.utf8)) })
        case .list(let items): return .list(items.map { $0.withMore(setup) })
        case .atom: return self
        }
    }

    private static let atoms = ["null", "true", "0", "1", "-1", "5.0", "1e2", "1.5", "65536", "4294967296", "-0", "18446744073709551616", "1e400", "\"\"", "\"x\"", "\"any\"",
                                "\"allow\"", "\"group\"", "\"host\"", "\"kind\"", "\"vpn\"", "\"10.1.2.3/8\"", "\"A.Example.\"", "\"  Two  Words \"", "{}", "[]", "[1]", "[\"x\",\"x\"]",
                                "{\"any\":{}}", "{\"kind\":\"any\"}", "{\"kind\":\"later\"}", "{\"kind\":\"until\",\"date\":0.1}", "\"11111111-1111-4111-8111-11111111111a\""]

    func damaged(_ setup: RandomSetup) -> Tree {
        switch self {
        case .object(var members) where !members.isEmpty:
            let index = setup.number(below: members.count)
            let (name, value) = members[index]
            switch setup.number(below: 12) {
            case 0: members.remove(at: index)
            case 1: members[index].value = .atom("null")
            case 2: members[index].value = .atom(setup.oneOf(Self.atoms))
            case 3: members.insert((name, .atom(setup.oneOf(Self.atoms))), at: setup.number(below: members.count))
            case 4: members[index].value = members[setup.number(below: members.count)].value
            default: members[index].value = value.damaged(setup)
            }
            return .object(members)
        case .list(var items) where !items.isEmpty:
            let index = setup.number(below: items.count)
            if setup.number(below: 4) == 0 { items.append(items[index]) } else { items[index] = items[index].damaged(setup) }
            return .list(items)
        default: return .atom(setup.oneOf(Self.atoms))
        }
    }
}
