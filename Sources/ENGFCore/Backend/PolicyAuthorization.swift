import Foundation
import os
import Security

public final class PolicyAuthorization: Sendable {
    public let externalForm: Data
    private let reference: OSAllocatedUnfairLock<AuthorizationRef?>

    public init() {
        var created: AuthorizationRef?
        if AuthorizationCreate(nil, nil, [], &created) != errAuthorizationSuccess { created = nil }
        externalForm = created.map(Self.externalForm) ?? Data()
        reference = OSAllocatedUnfairLock(uncheckedState: created)
    }

    deinit { free() }

    public func free() {
        let taken = reference.withLockUnchecked { state -> AuthorizationRef? in
            defer { state = nil }
            return state
        }
        if let taken { AuthorizationFree(taken, [.destroyRights]) }
    }

    private static func externalForm(_ ref: AuthorizationRef) -> Data {
        var external = AuthorizationExternalForm()
        guard AuthorizationMakeExternalForm(ref, &external) == errAuthorizationSuccess else { return Data() }
        return withUnsafeBytes(of: external.bytes) { Data($0) }
    }
}
