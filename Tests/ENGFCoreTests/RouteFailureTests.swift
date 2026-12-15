import Foundation
import Testing
@testable import ENGFCore

@Suite("Route failure") struct RouteFailureTests {
    @Test func aRefusingProxyFailsAtOnce() {
        #expect(RouteFailure.isDefiniteRefusal(target: .socks5(host: "127.0.0.1", port: 1080), posixCode: ECONNREFUSED))
        #expect(RouteFailure.isDefiniteRefusal(target: .httpConnect(host: "127.0.0.1", port: 8080), posixCode: ECONNREFUSED))
    }

    @Test func transientErrorsKeepTheGrace() {
        for code in [ENETUNREACH, EHOSTUNREACH, ETIMEDOUT, ECONNRESET, ENETDOWN] {
            #expect(!RouteFailure.isDefiniteRefusal(target: .socks5(host: "10.0.0.2", port: 1080), posixCode: code))
        }
    }

    @Test func interfacesAndOtherTargetsKeepTheGrace() {
        #expect(!RouteFailure.isDefiniteRefusal(target: .interface(name: "en0"), posixCode: ECONNREFUSED))
        #expect(!RouteFailure.isDefiniteRefusal(target: .unsupported(kind: "x"), posixCode: ECONNREFUSED))
        #expect(!RouteFailure.isDefiniteRefusal(target: nil, posixCode: ECONNREFUSED))
    }
}
