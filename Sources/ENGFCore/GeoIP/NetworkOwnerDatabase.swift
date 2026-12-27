import Foundation

public struct NetworkOwner: Sendable, Equatable, Hashable {
    public var number: Int
    public var organization: String

    public init(number: Int, organization: String) {
        self.number = number; self.organization = organization
    }
}

public final class NetworkOwnerDatabase: @unchecked Sendable {
    private let lock = NSLock()
    private var reader: MMDBReader?
    private var loads = 0

    public init(contentsOf url: URL? = nil) { load(contentsOf: url) }

    public var isLoaded: Bool { lock.withLock { reader != nil } }
    public var revision: Int { lock.withLock { loads } }

    public func load(contentsOf url: URL?) {
        let next = url.flatMap { try? MMDBReader(url: $0) }
        lock.withLock { reader = next; loads += 1 }
    }

    public func owner(ip: String) -> NetworkOwner? {
        guard let address = IPAddress(ip), !MMDBGeoIP.isNonRoutable(address),
              let place = lock.withLock({ reader })?.place(of: address, written: ip), let organization = place.owner else { return nil }
        let number = place.ownerNumber.flatMap { Int(exactly: $0.rounded(.towardZero)) } ?? 0
        return NetworkOwner(number: number, organization: organization)
    }
}
