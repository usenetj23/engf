import Foundation

public final class FilterControlInbox: @unchecked Sendable {
    public typealias ConfigurationHandler = @Sendable (FilterConfiguration, String) -> Void
    public typealias EnabledHandler = @Sendable (Bool) -> Void

    private let lock = NSLock()
    private let applyQueue: DispatchQueue
    private var heldConfiguration: (configuration: FilterConfiguration, digest: String)?
    private var heldEnabled: Bool?
    private var onConfiguration: ConfigurationHandler?
    private var onEnabled: EnabledHandler?
    private var pending: (configuration: FilterConfiguration, digest: String)?
    private var isDraining = false

    public init(applyQueue: DispatchQueue = DispatchQueue(label: "io.github.usenetj23.engf.filter.apply", qos: .userInitiated)) {
        self.applyQueue = applyQueue
    }

    public func receive(_ configuration: FilterConfiguration, digest: String = "") {
        lock.withLock {
            if onConfiguration != nil { enqueue(configuration, digest: digest) } else { heldConfiguration = (configuration, digest) }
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
            if let held = heldConfiguration { enqueue(held.configuration, digest: held.digest) }
            if let held = heldEnabled { onEnabled(held) }
            heldConfiguration = nil
            heldEnabled = nil
        }
    }

    func waitUntilApplied() { applyQueue.sync {} }

    private func enqueue(_ configuration: FilterConfiguration, digest: String) {
        pending = (configuration, digest)
        guard !isDraining else { return }
        isDraining = true
        applyQueue.async { self.drain() }
    }

    private func drain() {
        while let (next, handler) = lock.withLock({ () -> ((configuration: FilterConfiguration, digest: String), ConfigurationHandler)? in
            guard let next = pending, let handler = onConfiguration else { isDraining = false; return nil }
            pending = nil
            return (next, handler)
        }) {
            handler(next.configuration, next.digest)
        }
    }
}
