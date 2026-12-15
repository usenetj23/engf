import Foundation
import os

public struct LocalUser: Sendable, Hashable, Identifiable {
    public var id: UInt32
    public var name: String
    public init(id: UInt32, name: String) { self.id = id; self.name = name }
}

public enum LocalUsers {
    public static func people() -> [LocalUser] {
        var found: [UInt32: String] = [:]
        setpwent()
        defer { endpwent() }
        while let entry = getpwent() {
            let id = entry.pointee.pw_uid
            let name = String(cString: entry.pointee.pw_name)
            guard isPerson(id: id, name: name) else { continue }
            found[id] = name
        }
        return found.map { LocalUser(id: $0.key, name: $0.value) }.sorted { $0.name.localizedCaseInsensitiveCompare($1.name) == .orderedAscending }
    }

    static func isPerson(id: UInt32, name: String) -> Bool {
        id >= ProcessOwner.firstPersonID && id < 65_000 && !name.hasPrefix("_") && name != "nobody"
    }

    public static func name(for id: UInt32) -> String {
        names.withLock { cache in
            if let known = cache[id] { return known }
            let found = getpwuid(id).map { String(cString: $0.pointee.pw_name) } ?? String(id)
            cache[id] = found
            return found
        }
    }

    private static let names = OSAllocatedUnfairLock<[UInt32: String]>(initialState: [:])
}
