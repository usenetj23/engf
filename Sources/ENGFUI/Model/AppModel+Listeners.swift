import ENGFCore
import Foundation

extension AppModel {
    @discardableResult func pollListeners(now: Date) -> Task<Void, Never>? {
        guard isDetectionEnabled(.newListeningPort) else {
            if listenerWatch != ListenerWatch() { listenerWatch = ListenerWatch(); persistListenerWatch() }
            return nil
        }
        guard !isReadingListeners, let listeningScanner else { return nil }
        isReadingListeners = true
        return Task { [weak self] in
            let sockets = await listeningScanner()
            guard let self else { return }
            isReadingListeners = false
            guard let sockets, !sockets.isEmpty, isDetectionEnabled(.newListeningPort) else { return }
            guard listenerWatch.observe(sockets.filter { !self.isHidden($0.app) }, now: now) else { return }
            persistListenerWatch()
            refreshSecurityIntelligence(now: clock())
        }
    }

    func persistListenerWatch() {
        guard let json = try? JSONEncoder().encode(listenerWatch) else { return }
        persist(.setting(StoreKey.programListeners, String(decoding: json, as: UTF8.self)))
    }
}
