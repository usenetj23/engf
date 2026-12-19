import AppKit

final class FullScreenWatch {
    static let interval = Duration.seconds(5)

    private var ticker: Task<Void, Never>?
    private var observers: [NSObjectProtocol] = []

    var isRunning: Bool { ticker != nil }

    func start(onChange: @escaping @MainActor (_ activatedOwnApp: Bool?) -> Void) {
        guard ticker == nil else { return }
        let center = NSWorkspace.shared.notificationCenter
        let ownPID = ProcessInfo.processInfo.processIdentifier
        for name in [NSWorkspace.activeSpaceDidChangeNotification, NSWorkspace.didActivateApplicationNotification] {
            observers.append(center.addObserver(forName: name, object: nil, queue: .main) { note in
                let activated = note.userInfo?[NSWorkspace.applicationUserInfoKey] as? NSRunningApplication
                let isOwn = activated.map { $0.processIdentifier == ownPID }
                MainActor.assumeIsolated { onChange(isOwn) }
            })
        }
        ticker = Task {
            while !Task.isCancelled {
                try? await Task.sleep(for: Self.interval)
                if Task.isCancelled { return }
                onChange(nil)
            }
        }
    }

    func stop() {
        ticker?.cancel()
        ticker = nil
        let center = NSWorkspace.shared.notificationCenter
        observers.forEach(center.removeObserver)
        observers.removeAll()
    }
}
