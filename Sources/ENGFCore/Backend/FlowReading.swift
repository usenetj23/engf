import Foundation


public final class InspectionSlot: @unchecked Sendable {
    private let lock = NSLock()
    private var state: FlowInspection?

    public func withLock<T>(_ body: (inout FlowInspection?) -> T) -> T { lock.withLock { body(&state) } }
}

public struct FlowReaders: OptionSet, Sendable {
    public let rawValue: UInt16
    public init(rawValue: UInt16) { self.rawValue = rawValue }

    public static let waits = Self(rawValue: 1)
    public static let inspected = Self(rawValue: 2)
    public static let lingers = Self(rawValue: 4)
    public static let named = Self(rawValue: 8)
    public static let lookup = Self(rawValue: 16)
    public static let late = Self(rawValue: 32)
    public static let refused = Self(rawValue: 64)
    public static let inspectedForName = Self(rawValue: 128)
    public static let judged = Self(rawValue: 256)
}

public enum FlowRest: UInt8, Sendable {
    case allow = 0
    case passAndWatch = 1
    case passAndReadAll = 2
    case drop = 3
    case refused = 4
}
