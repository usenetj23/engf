@preconcurrency import Foundation
import ENGFCore

final class ProcessNewsHub: @unchecked Sendable {
    private static let suspectLimit = 256

    let tree = ProcessTree()
    private let queue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".news", qos: .userInitiated)
    private var follower: NSXPCConnection?
    private var follows = false
    private var suspects: [SuspectProcess] = []

    func publish(_ news: ProcessNews) {
        queue.async { [self] in
            suspects = Array((suspects + news.suspects).suffix(Self.suspectLimit))
            send(news)
        }
    }

    func setFollowing(_ on: Bool) {
        queue.async { [self] in
            guard follows != on else { return }
            follows = on
            send(ProcessNews(follows: on))
        }
    }

    func follow(_ peer: NSXPCConnection) {
        nonisolated(unsafe) let peer = peer
        queue.async { [self] in
            follower = peer
            send(ProcessNews(origins: tree.snapshot(), suspects: suspects, follows: follows))
        }
    }

    func dropped(_ token: ObjectIdentifier) {
        queue.async { [self] in
            if let current = follower, ObjectIdentifier(current) == token { follower = nil }
        }
    }

    private func send(_ news: ProcessNews) {
        guard !news.isEmpty, let follower,
              let filter = follower.remoteObjectProxyWithErrorHandler({ ES.log.error("telling the filter failed: \($0.localizedDescription, privacy: .public)") }) as? EndpointAppXPC
        else { return }
        for batch in EndpointIPC.batches(news) { filter.deliver(processes: batch) }
    }
}
