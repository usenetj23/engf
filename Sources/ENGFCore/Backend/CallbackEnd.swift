import Foundation
import ObjectiveC

public final class CallbackEnd {
    nonisolated(unsafe) private static var key: UInt8 = 0
    private let over: @Sendable () -> Void

    private init(_ over: @escaping @Sendable () -> Void) { self.over = over }

    deinit { over() }

    public static func watch<T: AnyObject>(_ object: T, _ over: @escaping @Sendable () -> Void) -> T {
        objc_setAssociatedObject(object, &key, CallbackEnd(over), .OBJC_ASSOCIATION_RETAIN)
        return object
    }
}
