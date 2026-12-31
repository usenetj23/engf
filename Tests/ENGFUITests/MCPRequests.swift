import Foundation
@testable import ENGFCore

extension ControlRequest {
    static func mcp(_ path: String, _ arguments: [String] = [], options: [String: [String]] = [:], payload: String? = nil) -> ControlRequest {
        ControlRequest(command: .mcp, call: ControlCall(path: path.split(separator: " ").map(String.init), arguments: arguments, options: options, json: true),
                       payload: payload)
    }

    static func mcpBlock(_ target: String, seconds: Int) -> ControlRequest { ControlRequest(command: .mcp, target: target, ttl: seconds) }
}
