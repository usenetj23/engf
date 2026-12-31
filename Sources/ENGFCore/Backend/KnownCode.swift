import Foundation

struct KnownCode {
    struct Seen: Codable, Hashable { var hash: String; var app: AppIdentity }

    private struct Claim { var signer: ClaimedSigner?; var isSpoiled: Bool }

    private struct Place: Hashable { var hash: String; var path: String }

    static let largestFile = 1 << 20

    private var verified: Latest<Place, AppIdentity>
    private var claims: Latest<String, Claim>
    private var places: [String: Set<Place>] = [:]
    static let mostPlaces = 8

    init(limit: Int) { verified = Latest(limit: limit); claims = Latest(limit: limit) }

    var counts: (verified: Int, claims: Int) { (verified.count, claims.count) }

    func app(_ hash: String, at path: String) -> AppIdentity? { verified[Place(hash: hash, path: path)] }

    func signer(of hash: String) -> ClaimedSigner? {
        guard let signing = places[hash]?.first.flatMap({ verified[$0] })?.signing else { return claims[hash]?.signer }
        return ClaimedSigner(identifier: signing.identifier, teamID: signing.teamID, status: CodeSigningFlags.ofVerified(isApple: signing.kind == .appleSystem))
    }

    func isSpoiled(_ hash: String) -> Bool { claims[hash]?.isSpoiled ?? false }

    mutating func keep(_ app: AppIdentity, for hash: String) {
        guard app.signing.isVerified, app.signing.cdhash == hash, !app.path.isEmpty else { return }
        let place = Place(hash: hash, path: app.path)
        places[hash, default: []].insert(place)
        forget(verified.keep(app, for: place))
        guard let all = places[hash], all.count > Self.mostPlaces, let oldest = verified.oldest(of: all) else { return }
        verified.remove([oldest])
        forget([oldest])
    }

    private mutating func forget(_ gone: [Place]) {
        for place in gone {
            places[place.hash]?.remove(place)
            if places[place.hash]?.isEmpty == true { places[place.hash] = nil }
        }
    }

    mutating func keep(claim: ClaimedSigner?, isSpoiled: Bool, for hash: String) {
        guard isSpoiled || claim.map({ !CodeSigningFlags.isAdHoc($0.status) }) ?? false else { return }
        claims.keep(Claim(signer: claim ?? claims[hash]?.signer, isSpoiled: isSpoiled || self.isSpoiled(hash)), for: hash)
    }

    func saved(running: [String: Set<String>]) -> Data? {
        let seen = verified.all.filter { running[$0.key.hash]?.contains($0.key.path) == true }.map { Seen(hash: $0.key.hash, app: $0.value) }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .sortedKeys
        return (try? encoder.encode(seen.sorted { ($0.hash, $0.app.path) < ($1.hash, $1.app.path) })).flatMap { $0.count <= Self.largestFile ? $0 : nil }
    }

    mutating func restore(_ data: Data, running: [String: Set<String>]) {
        guard data.count <= Self.largestFile, let seen = try? JSONDecoder().decode([Seen].self, from: data) else { return }
        for one in seen.prefix(verified.limit) where running[one.hash]?.contains(one.app.path) == true && app(one.hash, at: one.app.path) == nil { keep(one.app, for: one.hash) }
    }
}

struct Latest<Key: Hashable, Value> {
    private var kept: [Key: (order: UInt64, value: Value)] = [:]
    private var next: UInt64 = 0
    let limit: Int

    init(limit: Int) { self.limit = limit }

    var count: Int { kept.count }
    var all: [(key: Key, value: Value)] { kept.map { ($0.key, $0.value.value) } }
    subscript(key: Key) -> Value? { kept[key]?.value }

    @discardableResult
    mutating func keep(_ value: Value, for key: Key) -> [Key] {
        next += 1
        kept[key] = (next, value)
        guard kept.count > limit else { return [] }
        let gone = kept.sorted { $0.value.order < $1.value.order }.prefix(max(1, limit / 8)).map(\.key)
        remove(gone)
        return gone
    }

    mutating func remove(_ keys: [Key]) { for key in keys { kept[key] = nil } }

    func oldest(of keys: Set<Key>) -> Key? { keys.min { (kept[$0]?.order ?? 0) < (kept[$1]?.order ?? 0) } }
}
