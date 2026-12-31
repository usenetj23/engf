import Foundation
@testable import ENGFCore

extension ControlRequest {
    static func mcp(_ path: String, _ arguments: [String] = [], options: [String: [String]] = [:], payload: String? = nil) -> ControlRequest {
        ControlRequest(command: .mcp, call: ControlCall(path: path.split(separator: " ").map(String.init), arguments: arguments, options: options, json: true),
                       payload: payload)
    }

    static func mcpBlock(_ target: String, seconds: Int) -> ControlRequest { ControlRequest(command: .mcp, target: target, ttl: seconds) }
}

extension MCPService {
    static let maximumLine = 262_144
    static let maximumCalls = 8

    func receive(_ line: Data) { feed(ArraySlice(line + [0x0A])) }
}

enum MCPAnswer {
    static let maximumText = 600
    static let maximumBytes = 65_536
}

struct MCPTool {
    enum Effect { case reads, changes }

    static let maximumRows = 200
    static var all: [MCPTool] {
        final class Lines: @unchecked Sendable { var last = Data() }
        let lines = Lines()
        let service = MCPService(version: "1", send: { _, _ in throw ControlError.closed }, write: { lines.last = $0 })
        service.receive(Data(#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#.utf8))
        service.receive(Data(#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#.utf8))
        let answer = (try? JSONSerialization.jsonObject(with: lines.last)) as? [String: Any]
        let tools = (answer?["result"] as? [String: Any])?["tools"] as? [[String: Any]] ?? []
        return tools.map { MCPTool(definition: $0) }
    }

    var definition: [String: Any]
    var name: String { definition["name"] as? String ?? "" }
    var effect: Effect { (definition["annotations"] as? [String: Any])?["readOnlyHint"] as? Bool == true ? .reads : .changes }

    func choices(_ parameter: String) -> [String]? {
        let schema = definition["inputSchema"] as? [String: Any], parameters = schema?["properties"] as? [String: [String: Any]]
        return parameters?[parameter]?["enum"] as? [String]
    }
}
