import Foundation

public struct ProxyInterception: Sendable, Hashable {
    public private(set) var isIntercepting = false
    private var start = 0

    public init() {}

    public mutating func starting() -> Int {
        start &+= 1
        isIntercepting = false
        return start
    }

    public mutating func settingsApplied(start: Int, failed: Bool) {
        guard start == self.start else { return }
        isIntercepting = !failed
    }

    public mutating func stopped() {
        start &+= 1
        isIntercepting = false
    }
}
