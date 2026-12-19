import Foundation
import Security
import Testing
@testable import ENGFCore

struct PolicyAuthorizationTests {
    @Test func eachChangeGetsItsOwnAuthorization() {
        let first = PolicyAuthorization()
        let second = PolicyAuthorization()
        #expect(first.externalForm.count == EndpointIPC.authorizationFormLength)
        #expect(second.externalForm.count == EndpointIPC.authorizationFormLength)
        #expect(first.externalForm != second.externalForm)
        first.free()
        second.free()
    }

    @Test func aFreedAuthorizationCannotBeUsedAgain() {
        let authorization = PolicyAuthorization()
        #expect(Self.resolves(authorization.externalForm))
        authorization.free()
        authorization.free()
        #expect(!Self.resolves(authorization.externalForm))
    }

    @Test func theWeakenRightAsksEveryTime() {
        let rule = EndpointIPC.weakenRightRule
        #expect(rule["class"] as? String == "user")
        #expect(rule["group"] as? String == "admin")
        #expect(rule["timeout"] as? Int == 0)
        #expect(rule["shared"] as? Bool == false)
        #expect(rule["allow-root"] as? Bool == false)
        #expect(rule["authenticate-user"] as? Bool == true)
    }

    private static func resolves(_ form: Data) -> Bool {
        guard form.count == EndpointIPC.authorizationFormLength else { return false }
        var external = AuthorizationExternalForm()
        withUnsafeMutableBytes(of: &external.bytes) { _ = form.copyBytes(to: $0) }
        var ref: AuthorizationRef?
        guard AuthorizationCreateFromExternalForm(&external, &ref) == errAuthorizationSuccess, let ref else { return false }
        AuthorizationFree(ref, [])
        return true
    }
}
