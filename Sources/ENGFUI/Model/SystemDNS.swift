import Foundation
import ENGFCore

public enum SystemDNSState: Sendable, Equatable {
    case none
    case waiting(EncryptedDNS?)
    case active(EncryptedDNS?)
}

public protocol SystemDNSController: Sendable {
    func state() async throws -> SystemDNSState
    func save(_ resolver: EncryptedDNS) async throws
    func remove() async throws
}

extension AppModel {
    public func refreshSystemDNS() async {
        guard let systemDNS else { return }
        let state = (try? await systemDNS.state()) ?? .none
        if state != systemDNSState { systemDNSState = state }
    }

    public func setSystemDNS(_ resolver: EncryptedDNS?, by origin: ChangeOrigin = .user) async {
        guard let systemDNS, permitsChange(by: origin) else { return }
        do {
            if let resolver { try await systemDNS.save(resolver) } else { try await systemDNS.remove() }
        } catch {
            fail(tr("Couldn’t change the system DNS setting"), error.localizedDescription)
        }
        await refreshSystemDNS()
    }
}
