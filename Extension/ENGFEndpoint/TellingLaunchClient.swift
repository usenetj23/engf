import EndpointSecurity
import ENGFCore
import Foundation

final class TellingLaunchClient: EndpointCapability {
    private static let mostArguments: UInt32 = 256

    private let engine: TellingLaunchEngine
    private let loss: EventLossCounter
    private var client: OpaquePointer?
    private var isInverted = false

    init(engine: TellingLaunchEngine, loss: EventLossCounter) { self.engine = engine; self.loss = loss }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("telling launches", loss: loss, handler: { [engine] _, message in Self.handle(message, engine) }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client, select(client), ES.subscribe(client, [ES_EVENT_TYPE_NOTIFY_EXEC]) else {
            ES.log.error("could not watch the launches of macOS's tools")
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private func select(_ client: OpaquePointer) -> Bool {
        guard es_unmute_all_paths(client) == ES_RETURN_SUCCESS, es_unmute_all_target_paths(client) == ES_RETURN_SUCCESS,
              TellingLaunch.allCases.allSatisfy({ es_mute_path(client, $0.tool, ES_MUTE_PATH_TYPE_TARGET_LITERAL) == ES_RETURN_SUCCESS })
        else { return false }
        if !isInverted {
            guard es_invert_muting(client, ES_MUTE_INVERSION_TYPE_TARGET_PATH) == ES_RETURN_SUCCESS else { return false }
            isInverted = true
        }
        return true
    }

    private static func handle(_ message: UnsafePointer<es_message_t>, _ engine: TellingLaunchEngine) {
        guard message.pointee.event_type == ES_EVENT_TYPE_NOTIFY_EXEC else { return }
        var exec = message.pointee.event.exec
        guard exec.target.pointee.is_platform_binary,
              var matcher = TellingLaunch.Matcher(path: raw(exec.target.pointee.executable.pointee.path)) else { return }
        for index in 1..<max(1, min(es_exec_arg_count(&exec), mostArguments)) where matcher.matches(raw(es_exec_arg(&exec, index))) {
            let starter = message.pointee.process.pointee
            let responsible = message.pointee.version >= 4 ? ES.path(of: starter.responsible_audit_token) : nil
            return engine.note(matcher.launch, startedBy: ES.text(starter.executable.pointee.path).value, responsible: responsible)
        }
    }

    private static func raw(_ token: es_string_token_t) -> UnsafeRawBufferPointer {
        UnsafeRawBufferPointer(start: token.data, count: token.data == nil ? 0 : token.length)
    }
}
