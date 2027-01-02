import EndpointSecurity
import ENGFCore
import Foundation

final class ProcessTreeClient: EndpointCapability {
    private static let events = [ES_EVENT_TYPE_NOTIFY_FORK, ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_EXIT]
    private static let readQueue = DispatchQueue(label: EndpointIPC.extensionBundleID + ".tree", qos: .utility)

    private let tree: ProcessTree
    private let publish: @Sendable (ProcessNews) -> Void
    private let loss: EventLossCounter
    private var client: OpaquePointer?

    init(tree: ProcessTree, loss: EventLossCounter, publish: @escaping @Sendable (ProcessNews) -> Void) {
        self.tree = tree; self.loss = loss; self.publish = publish
    }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("processes", loss: loss, handler: { [tree, publish] _, message in
                let news = Self.record(message.pointee, tree)
                if !news.isEmpty { publish(news) }
            }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client, es_unmute_all_paths(client) == ES_RETURN_SUCCESS, ES.subscribe(client, Self.events) else {
            ES.log.error("could not follow which program started which")
            return .failed
        }
        Self.readQueue.async { [tree, publish] in Self.learnRunning(tree, publish) }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
        tree.removeAll()
    }

    private static func record(_ message: es_message_t, _ tree: ProcessTree) -> ProcessNews {
        let process = message.process.pointee
        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_FORK:
            let child = message.event.fork.child.pointee
            tree.forked(ES.key(child), from: ES.key(process), running: ES.program(process))
            guard InterpreterScript.isInterpreter(ES.text(process.executable.pointee.path).value) else { return ProcessNews() }
            return ProcessNews(forks: [.init(pid: audit_token_to_pid(child.audit_token), version: audit_token_to_pidversion(child.audit_token),
                                             parent: audit_token_to_pid(process.audit_token), parentVersion: audit_token_to_pidversion(process.audit_token))])
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            let target = message.event.exec.target.pointee
            var news = tree.executed(ES.key(process), ES.program(target))
            if message.version >= 3, InterpreterScript.isInterpreter(ES.text(target.executable.pointee.path).value) {
                let folder = ES.text(message.event.exec.cwd.pointee.path)
                let token = target.audit_token
                if folder.isExact {
                    news.folders = [.init(pid: audit_token_to_pid(token), version: audit_token_to_pidversion(token), path: folder.value,
                                          seconds: Int64(message.time.tv_sec), microseconds: Int32(message.time.tv_nsec / 1_000))]
                }
            }
            return news
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            return tree.exited(ES.key(process))
        default:
            return ProcessNews()
        }
    }

    private static func learnRunning(_ tree: ProcessTree, _ publish: (ProcessNews) -> Void) {
        let running = RunningProcess.all(claims: true).compactMap { found -> ProcessTree.Running? in
            guard found.pid > 1, let (key, parent) = ProcessKey.read(pid: found.pid) else { return nil }
            return ProcessTree.Running(process: key, parent: parent > 1 ? ProcessKey.read(pid: parent)?.key : nil, program: StartedProgram(found))
        }
        tree.learned(running)
        for found in running where ProcessKey.read(pid: found.process.pid)?.key != found.process {
            let news = tree.exited(found.process)
            if !news.isEmpty { publish(news) }
        }
    }
}
