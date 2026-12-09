import Foundation
import Testing
@testable import ENGFCore

@Suite("Redacting diagnostics") struct RedactionTests {
    private func clean(_ text: String) -> String { Redaction.apply(text, names: ["jankowalski", "Jans-MacBook"]) }

    @Test(arguments: [
        ("/Users/jankowalski/Library/x", "/Users/<user>/Library/x"),
        ("connect to 203.0.113.9:443", "connect to <address>:443"),
        ("peer 2001:db8::1 closed", "peer <address> closed"),
        ("listening on ::1 and fe80::a1:2%en0", "listening on <address> and <address>%en0"),
        ("mac aa:bb:cc:dd:ee:ff seen", "mac <address> seen"),
        ("write to jan@example.com now", "write to <email> now"),
        ("lookup api.secret-corp.example failed", "lookup <host> failed"),
        ("on Jans-MacBook by jankowalski", "on <name> by <name>"),
        ("lookup api.secret-corp.app failed", "lookup <host> failed"),
    ])
    func removes(from: String, to: String) { #expect(clean(from) == to) }

    @Test(arguments: [
        "eNGF: 0.1 (20)", "macOS: 27.2 (26C5021)", "12:30:45 [filter] started", "subsystem io.github.usenetj23.engf.app",
        "opened engf.sqlite", "com.apple.Safari asked", "FilterDataProvider.swift:12", "Filter active, Alert mode",
        "/Applications/eNGF.app/Contents", "launched Safari.app",
    ])
    func keeps(text: String) { #expect(clean(text) == text) }
}
