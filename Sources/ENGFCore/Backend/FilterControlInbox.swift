import Foundation

public final class FilterControlInbox: @unchecked Sendable {
    public typealias ConfigurationHandler = @Sendable (FilterConfiguration, String) -> Void
    public typealias EnabledHandler = @Sendable (Bool) -> Void

    private let lock = NSLock()
    private var heldConfiguration: (configuration: FilterConfiguration, digest: String)?
    private var heldEnabled: Bool?
    private var onConfiguration: ConfigurationHandler?
    private var onEnabled: EnabledHandler?

    public init() {}

    public func receive(_ configuration: FilterConfiguration, digest: String = "") {
        lock.withLock {
            if let onConfiguration { onConfiguration(configuration, digest) } else { heldConfiguration = (configuration, digest) }
        }
    }

    public func receive(enabled: Bool) {
        lock.withLock {
            if let onEnabled { onEnabled(enabled) } else { heldEnabled = enabled }
        }
    }

    public func attach(onConfiguration: @escaping ConfigurationHandler, onEnabled: @escaping EnabledHandler) {
        lock.withLock {
            self.onConfiguration = onConfiguration
            self.onEnabled = onEnabled
            if let held = heldConfiguration { onConfiguration(held.configuration, held.digest) }
            if let held = heldEnabled { onEnabled(held) }
            heldConfiguration = nil
            heldEnabled = nil
        }
    }
}
