import EndpointSecurity
import ENGFCore
import Foundation

final class SystemNoticeClient: EndpointCapability {
    private static let debugged: UInt32 = 0x1000_0000

    private let queue: SystemNoticeQueue
    private let loss: EventLossCounter
    private let publish: @Sendable (ProcessNews) -> Void
    private var client: OpaquePointer?

    init(queue: SystemNoticeQueue, loss: EventLossCounter, publish: @escaping @Sendable (ProcessNews) -> Void) {
        self.queue = queue; self.loss = loss; self.publish = publish
    }

    private static var events: [es_event_type_t] {
        var events = [ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD, ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN, ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH,
                      ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED, ES_EVENT_TYPE_NOTIFY_PROFILE_ADD, ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED,
                      ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE]
        if #available(macOS 15.4, *) { events.append(ES_EVENT_TYPE_NOTIFY_TCC_MODIFY) }
        return events
    }

    func start() -> EndpointClientState {
        if client == nil {
            switch ES.newClient("notices", loss: loss, handler: { [queue, publish] _, message in
                guard let notice = Self.notice(in: message.pointee) else { return }
                if notice.kind == .launchItem, notice.name.hasPrefix("/"), notice.name.hasSuffix(".plist"),
                   let owner = notice.user.flatMap(uid_t.init) {
                    return LaunchItemEnvironment.reading(atPath: notice.name, owner: owner) { reading in
                        var read = notice
                        if case .inserted(let value) = reading { read.insertedLibraries = value }
                        read.isEnvironmentUnreadable = reading == .unreadable ? true : nil
                        queue.add(read)
                    }
                }
                queue.add(notice)
                if notice.kind == .signatureInvalid {
                    publish(ProcessNews(suspects: [SuspectProcess(process: ES.key(message.pointee.process.pointee), reason: .signatureInvalid, at: notice.at,
                                                                  program: CaptureProcess.cut(notice.path ?? notice.name))]))
                }
            }) {
            case .success(let new): client = new
            case .failure(let failure): return failure.state
            }
        }
        guard let client, !Self.events.filter({ ES.subscribe(client, [$0]) }).isEmpty else {
            ES.log.error("could not subscribe to system notices")
            return .failed
        }
        return .running
    }

    func stop() {
        if let client { es_unsubscribe_all(client) }
    }

    private static func notice(in message: es_message_t) -> SystemNotice? {
        let event = message.event
        let at = Date(timeIntervalSince1970: TimeInterval(message.time.tv_sec) + TimeInterval(message.time.tv_nsec) / 1_000_000_000)
        switch message.event_type {
        case ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD: return launchItem(event.btm_launch_item_add.pointee, at)
        case ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN:
            let login = event.openssh_login.pointee
            return SystemNotice(kind: .remoteLogin, at: at, name: "sshd", address: address(login.source_address, login.source_address_type),
                                user: ES.nonEmpty(login.username), succeeded: login.success)
        case ES_EVENT_TYPE_NOTIFY_SCREENSHARING_ATTACH:
            let login = event.screensharing_attach.pointee
            return SystemNotice(kind: .screenSharing, at: at, name: "screensharingd",
                                address: address(login.source_address, login.source_address_type),
                                user: ES.nonEmpty(login.authentication_username) ?? ES.nonEmpty(login.session_username), succeeded: login.success)
        case ES_EVENT_TYPE_NOTIFY_XP_MALWARE_DETECTED:
            let found = event.xp_malware_detected.pointee
            let executable = message.version >= 10 ? ES.nonEmpty(found.detected_executable) : nil
            return SystemNotice(kind: .malware, at: at, name: ES.nonEmpty(found.malware_identifier) ?? "malware",
                                path: executable ?? ES.nonEmpty(found.detected_path))
        case ES_EVENT_TYPE_NOTIFY_PROFILE_ADD:
            let added = event.profile_add.pointee, profile = added.profile.pointee
            return SystemNotice(kind: .profile, at: at, name: ES.nonEmpty(profile.display_name) ?? ES.nonEmpty(profile.identifier) ?? "unnamed",
                                signingID: ES.nonEmpty(profile.identifier), addedBy: path(of: added.instigator), succeeded: !added.is_update,
                                isManaged: profile.install_source == ES_PROFILE_SOURCE_MANAGED)
        case ES_EVENT_TYPE_NOTIFY_CS_INVALIDATED: return signatureInvalid(message.process.pointee, at)
        case ES_EVENT_TYPE_NOTIFY_GATEKEEPER_USER_OVERRIDE: return override(event.gatekeeper_user_override.pointee, at)
        default:
            if #available(macOS 15.4, *), message.event_type == ES_EVENT_TYPE_NOTIFY_TCC_MODIFY { return permission(event.tcc_modify.pointee, at) }
            return nil
        }
    }

    private static func launchItem(_ added: es_event_btm_launch_item_add_t, _ at: Date) -> SystemNotice? {
        let item = added.item.pointee
        let app = ES.nonEmpty(item.app_url).map { filePath($0, in: nil) }
        guard let name = ES.nonEmpty(item.item_url).map({ filePath($0, in: app) }) else { return nil }
        let program = ES.nonEmpty(added.executable_path).map { filePath($0, in: app) } ?? app
        return SystemNotice(kind: .launchItem, at: at, name: name, path: program, teamID: added.app.flatMap { ES.nonEmpty($0.pointee.team_id) },
                            addedBy: path(of: added.instigator), user: String(item.uid), isManaged: item.managed)
    }

    private static func signatureInvalid(_ process: es_process_t, _ at: Date) -> SystemNotice? {
        guard process.team_id.length > 0 || process.is_platform_binary, process.codesigning_flags & debugged == 0 else { return nil }
        let path = ES.text(process.executable.pointee.path).value
        return SystemNotice(kind: .signatureInvalid, at: at, name: (path as NSString).lastPathComponent, path: path,
                            signingID: ES.nonEmpty(process.signing_id), teamID: ES.nonEmpty(process.team_id))
    }

    private static func override(_ event: es_event_gatekeeper_user_override_t, _ at: Date) -> SystemNotice? {
        let isPath = event.file_type == ES_GATEKEEPER_USER_OVERRIDE_FILE_TYPE_PATH
        let path = ES.text(isPath ? event.file.file_path : event.file.file.pointee.path).value
        guard !path.isEmpty else { return nil }
        let signer = event.signing_info?.pointee
        return SystemNotice(kind: .gatekeeperOverride, at: at, name: (path as NSString).lastPathComponent, path: path,
                            signingID: signer.flatMap { ES.nonEmpty($0.signing_id) }, teamID: signer.flatMap { ES.nonEmpty($0.team_id) })
    }

    @available(macOS 15.4, *)
    private static func permission(_ event: es_event_tcc_modify_t, _ at: Date) -> SystemNotice? {
        let service = ES.text(event.service).value
        guard WatchedPermission(rawValue: service) != nil, event.right == ES_TCC_AUTHORIZATION_RIGHT_ALLOWED,
              event.update_type == ES_TCC_EVENT_TYPE_CREATE || event.update_type == ES_TCC_EVENT_TYPE_MODIFY,
              let identity = ES.nonEmpty(event.identity) else { return nil }
        let isPath = event.identity_type == ES_TCC_IDENTITY_TYPE_EXECUTABLE_PATH
        let byUser = event.reason == ES_TCC_AUTHORIZATION_REASON_USER_CONSENT || event.reason == ES_TCC_AUTHORIZATION_REASON_USER_SET
        return SystemNotice(kind: .permission, at: at, name: service, path: isPath ? identity : nil, signingID: isPath ? nil : identity,
                            addedBy: path(of: event.instigator), isManaged: !byUser)
    }

    private static func path(of process: UnsafeMutablePointer<es_process_t>?) -> String? {
        process.flatMap { ES.nonEmpty($0.pointee.executable.pointee.path) }
    }

    private static func address(_ text: es_string_token_t, _ type: es_address_type_t) -> String? {
        type == ES_ADDRESS_TYPE_IPV4 || type == ES_ADDRESS_TYPE_IPV6 ? ES.nonEmpty(text) : nil
    }

    private static func filePath(_ text: String, in app: String?) -> String {
        var path = text
        if text.hasPrefix("file:"), let url = URL(string: text) { path = url.path(percentEncoded: false) }
        if !path.hasPrefix("/"), let app { path = app + "/" + path }
        while path.count > 1, path.hasSuffix("/") { path.removeLast() }
        return path
    }
}
