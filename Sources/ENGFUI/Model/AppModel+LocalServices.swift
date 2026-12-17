import Foundation
import ENGFCore

extension AppModel {
    func refreshLocalServices() async {
        let (sockets, services, running) = await Self.scanLocalServices(mcpServers)
        if sockets != localSockets { localSockets = sockets }
        apply(services: services, runningMCP: running, now: Date())
    }

    func apply(services: [LocalService], runningMCP running: Set<MCPServer.ID>, now: Date) {
        if services != localServices { localServices = services }
        for service in services {
            for client in service.clients { seenClients[service.id, default: [:]][client.label] = now }
        }
        if running != runningMCP { runningMCP = running }
    }

    @concurrent private static func scanLocalServices(_ servers: [MCPServer]) async -> ([LocalSocket], [LocalService], Set<MCPServer.ID>) {
        let sockets = LocalServiceScanner.sockets(), commands = TextList(servers.isEmpty ? [] : LocalServiceScanner.runningCommands(), text: \.self)
        return (sockets, LocalServiceScanner.scan(sockets: sockets), Set(servers.filter { $0.isRunning(in: commands) }.map(\.id)))
    }

    func knownHostNames() -> [String: String] {
        var names = resolvedHosts.filter { !$0.value.isEmpty }
        for i in connections.indices { if let host = connections[i].endpoint.host { names[connections[i].endpoint.ip] = host } }
        return names
    }

    func reloadMCPServers() async {
        mcpServers = await Self.readMCPServers()
    }

    @concurrent private static func readMCPServers() async -> [MCPServer] { MCPConfig.load() }

    func askForModels(_ service: LocalService) async {
        modelAnswers[service.id] = await LocalModelProbe.ask(port: service.port)
    }

    @discardableResult
    func blockIncoming(to service: LocalService, from address: String? = nil) -> Bool {
        guard let group = defaultGroup, let path = AppIdentityResolver.executablePath(pid: service.pid) else { return false }
        let app = AppIdentityResolver().identity(executablePath: path).ref()
        let server: ServerMatcher
        if let address {
            guard let network = CIDR(address), IPAddress(address)?.isLoopback == false else { return false }
            server = .cidr(network)
        } else {
            server = .any
        }
        let condition = RuleCondition(app: .app(app), server: server, port: .any, transport: .any, direction: .incoming)
        if !rules.contains(where: { $0.action == .deny && $0.isEnabled && $0.condition == condition }) {
            placeOnTop(addRule(Rule(action: .deny, condition: condition, groupID: group.id)))
        }
        return true
    }
}
