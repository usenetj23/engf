import SwiftUI
import AppKit
import ENGFCore

struct LocalServicesScreen: View {
    @Environment(AppModel.self) private var model

    enum Pane: String, CaseIterable {
        case listening = "Listening", sockets = "Sockets", mcp = "MCP Servers", ai = "AI Connections"

        static func offered(hasServers: Bool, hasAIConnections: Bool, current: Pane) -> [Pane] {
            allCases.filter { pane in
                switch pane {
                case .listening, .sockets: true
                case .mcp: hasServers || current == .mcp
                case .ai: hasAIConnections || current == .ai
                }
            }
        }

        func kept(hasServers: Bool, hasAIConnections: Bool) -> Pane {
            Self.offered(hasServers: hasServers, hasAIConnections: hasAIConnections, current: .listening).contains(self) ? self : .listening
        }
    }
    enum Transport: String, CaseIterable { case all = "All", tcp = "TCP", udp = "UDP" }

    private static let refresh = Duration.seconds(3)

    @State private var pane: Pane
    @State private var serviceID: LocalService.ID?
    @State private var serverID: MCPServer.ID?
    @State private var showInspector = true
    @State private var note: String?
    @State private var aiRowID: String?
    @State private var containing: ContainTarget?
    @State private var transport = Transport.all
    @State private var hideListening = false
    @State private var hideLoopback = false
    @State private var socketID: LocalSocket.ID?
    @State private var hasServers = false
    @State private var hasAIConnections = false

    init(pane: Pane = .listening) {
        _pane = State(initialValue: pane)
    }

    private var needle: String { model.searchText.trimmingCharacters(in: .whitespaces) }

    private func found(_ texts: [String]) -> Bool {
        needle.isEmpty || texts.contains { $0.localizedCaseInsensitiveContains(needle) }
    }

    private var services: [LocalService] {
        let found = model.localServices.filter { found([$0.name, $0.process, String($0.port), $0.command, $0.kind.rawValue]) }
        let rank = { (service: LocalService) in model.flaws(of: service)?.isWarning != true ? 2 : service.reachableFromNetwork ? 0 : 1 }
        return (0...2).flatMap { place in found.filter { rank($0) == place } }
    }

    private var servers: [MCPServer] {
        model.mcpServers.filter { found([$0.name, $0.client, $0.launch]) }
    }

    var body: some View {
        Group {
            switch pane {
            case .listening: listening
            case .sockets: sockets
            case .mcp: mcp
            case .ai: ai
            }
        }
        .navigationTitle(Route.localServices.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem {
                Picker("View", selection: $pane) {
                    ForEach(Pane.offered(hasServers: hasServers, hasAIConnections: hasAIConnections, current: pane), id: \.self) {
                        Text($0.rawValue).tag($0)
                    }
                }
                .pickerStyle(.segmented)
                .help("Listening programs, every socket, MCP servers or connections to AI providers")
            }
            if hasServers || hasAIConnections {
                ToolbarItem {
                    Button("Export AI Inventory…", systemImage: "square.and.arrow.up") { model.exportAIInventory() }
                        .help("Save the AI agents found, their MCP servers, providers contacted and rules as a JSON file. Nothing leaves this Mac.")
                }
            }
            if pane == .ai {
                ToolbarItem {
                    Button("Contain This Agent…", systemImage: "lock.shield") {
                        if let process = aiRowID?.split(separator: "|").first.map(String.init) { containing = containTarget(process) }
                    }
                    .disabled(aiRowID.flatMap { $0.split(separator: "|").first.map(String.init) }.flatMap(containTarget) == nil)
                    .help("Limit the selected AI agent, and every program it starts, to its provider and the servers you tick")
                }
            }
            ToolbarItem {
                Button("Refresh", systemImage: "arrow.clockwise") {
                    Task {
                        await model.reloadMCPServers()
                        await model.refreshLocalServices()
                    }
                }
                .help("Read the ports and settings files again")
            }
            ToolbarItem {
                Button("Inspector", systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help("Show or hide details of the selection")
            }
        }
        .sheet(item: $containing) { ContainAgentSheet(agent: $0.agent, known: $0.known) }
        .columnInspector(isPresented: $showInspector, width: .detail) {
            inspector
        }
        .task {
            await model.reloadMCPServers()
            while !Task.isCancelled {
                await model.refreshLocalServices()
                await model.refreshServiceFlaws()
                notePanes()
                try? await Task.sleep(for: Self.refresh)
            }
        }
    }

    private func notePanes() {
        hasServers = !model.mcpServers.isEmpty
        hasAIConnections = !AIWatch.perProcessMatrix(model.connectionTotals, since: Date().addingTimeInterval(-86_400)).isEmpty
        pane = pane.kept(hasServers: hasServers, hasAIConnections: hasAIConnections)
    }

    private var subtitle: String {
        switch pane {
        case .listening: "\(model.localServices.count) listening ports of your programs"
        case .sockets: "\(model.localSockets.count) sockets of your programs"
        case .mcp: "\(model.mcpServers.count) configured, \(model.runningMCP.count) seen running"
        case .ai: "Last 24 hours"
        }
    }

    private var listening: some View {
        ListTable(services, name: "localServices", label: "Listening services", columns: [
            OutlineColumn(id: "service", title: "Service", ideal: 180, min: 120, order: KeyPathComparator(\.name)) { .text($0.name, help: $0.command) },
            OutlineColumn(id: "kind", title: "Kind", ideal: 110, min: 80, order: KeyPathComparator(\.kind.rawValue)) { .text($0.kind == .other ? "" : $0.kind.rawValue) },
            OutlineColumn(id: "port", title: "Port", ideal: 60, order: KeyPathComparator(\.port)) { .text(String($0.port)) },
            OutlineColumn(id: "version", title: "Version", ideal: 90, min: 60, order: nil) { service in
                let flaws = model.flaws(of: service)
                return .text(flaws.map { $0.program.version ?? "Unknown" } ?? "", color: flaws?.isWarning == true ? NSColor(Theme.attention) : .labelColor, help: flaws?.note)
            },
            OutlineColumn(id: "reachable", title: "Reachable", ideal: 120, min: 90, order: nil) {
                .text($0.reachableFromNetwork ? "From the network" : "This Mac only", color: $0.reachableFromNetwork ? NSColor(Theme.attention) : .secondaryLabelColor)
            },
            OutlineColumn(id: "clients", title: "Connected now", ideal: 220, min: 120, order: nil) { service in
                let names = Set(service.clients.map(\.label)).sorted().joined(separator: ", ")
                return .text(names, help: names)
            },
            OutlineColumn(id: "pid", title: "PID", ideal: 60, order: KeyPathComparator(\.pid)) { .text(String($0.pid)) },
        ], fill: "clients", selection: $serviceID.asSet())
        .overlay {
            if services.isEmpty { ContentUnavailableView("Nothing Listening", systemImage: "server.rack") }
        }
    }

    private var shownSockets: [LocalSocket] {
        model.localSockets.filter { socket in
            (transport == .all || socket.transport == transport.rawValue)
                && !(hideListening && (socket.isListening || socket.remoteAddress == nil))
                && !(hideLoopback && socket.isLoopback)
                && found([socket.process, String(socket.pid), socket.localAddress, String(socket.localPort),
                          socket.remoteAddress ?? "", socket.remotePort.map(String.init) ?? ""])
        }
    }

    private var sockets: some View {
        let rows = shownSockets
        let names = model.knownHostNames()
        return VStack(spacing: 0) {
            HStack {
                Picker("Protocol", selection: $transport) {
                    ForEach(Transport.allCases, id: \.self) { Text($0.rawValue).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help("Show TCP, UDP or both")
                Toggle("Hide listening", isOn: $hideListening).help("Leave out sockets that only wait")
                Toggle("Hide loopback", isOn: $hideLoopback).help("Leave out connections that stay on this Mac")
                Spacer()
                Text("\(Formatting.count(rows.count)) sockets").foregroundStyle(.secondary)
            }
            .padding(Theme.Spacing.s)
            ListTable(rows, name: "localSockets", label: "Sockets", columns: socketColumns(names), fill: "name", sortedBy: KeyPathComparator(\.process), selection: $socketID.asSet()) { ids in
                if let socket = rows.first(where: { ids.contains($0.id) }), let address = socket.remoteAddress {
                    CaptureDestinationMenu(host: names[address], address: address, port: socket.remotePort)
                }
            }
        }
    }

    private func socketColumns(_ names: [String: String]) -> [OutlineColumn<LocalSocket>] {
        [
            OutlineColumn(id: "name", title: "Name", ideal: 160, min: 100, order: KeyPathComparator(\.process)) { .text($0.process, help: $0.process) },
            OutlineColumn(id: "pid", title: "PID", ideal: 60, order: KeyPathComparator(\.pid)) { .text(String($0.pid)) },
            OutlineColumn(id: "protocol", title: "Protocol", ideal: 66, order: KeyPathComparator(\.transport)) { .text($0.isIPv6 ? "\($0.transport)6" : $0.transport) },
            OutlineColumn(id: "localAddress", title: "Local address", ideal: 130, min: 90, order: KeyPathComparator(\.localAddress)) { .text($0.localAddress, help: $0.localAddress) },
            OutlineColumn(id: "localPort", title: "Local port", ideal: 76, order: KeyPathComparator(\.localPort)) { .text($0.localPort == 0 ? "" : String($0.localPort)) },
            OutlineColumn(id: "remoteAddress", title: "Remote address", ideal: 130, min: 90, order: nil) { .text($0.remoteAddress ?? "", help: $0.remoteAddress) },
            OutlineColumn(id: "remotePort", title: "Remote port", ideal: 84, order: nil) { .text($0.remotePort.map(String.init) ?? "") },
            OutlineColumn(id: "remoteHost", title: "Remote host", ideal: 170, min: 90, order: nil) { socket in
                let name = socket.remoteAddress.flatMap { names[$0] } ?? ""
                return .text(name, help: name)
            },
            OutlineColumn(id: "remoteService", title: "Remote service", ideal: 100, min: 60, order: nil) { .text($0.remotePort.flatMap(PortServices.name(for:)) ?? "") },
            OutlineColumn(id: "state", title: "State", ideal: 90, min: 60, order: KeyPathComparator(\.state)) { .text($0.stateTitle) },
        ]
    }

    private var mcp: some View {
        ListTable(servers, name: "mcpServers", label: "MCP servers", columns: [
            OutlineColumn(id: "server", title: "Server", ideal: 150, min: 100, order: KeyPathComparator(\.name)) { .text($0.name, help: $0.name) },
            OutlineColumn(id: "client", title: "Used by", ideal: 110, min: 80, order: KeyPathComparator(\.client)) { .text($0.client) },
            OutlineColumn(id: "type", title: "Type", ideal: 100, order: nil) { .text($0.isRemote ? ($0.isLocalURL ? "Local address" : "Remote") : "Program") },
            OutlineColumn(id: "state", title: "State", ideal: 70, order: nil) {
                .text($0.disabled ? "Disabled" : model.runningMCP.contains($0.id) ? "Running" : "", color: $0.disabled ? .secondaryLabelColor : NSColor(Theme.allowed))
            },
            OutlineColumn(id: "launch", title: "Starts or connects to", ideal: 320, min: 160, order: KeyPathComparator(\.launch)) {
                CellContent(parts: [.text($0.launch)], truncatesMiddle: true, help: $0.launch)
            },
        ], fill: "launch", selection: $serverID.asSet())
        .overlay {
            if servers.isEmpty { ContentUnavailableView("No MCP Servers Found", systemImage: "puzzlepiece.extension") }
        }
    }

    struct ContainTarget: Identifiable {
        let agent: AppRef, known: KnownAgent
        var id: String { known.id }
    }

    nonisolated private struct AIRow: Identifiable {
        let process: String, provider: String
        let sent: UInt64, received: UInt64
        let count: Int
        var id: String { "\(process)|\(provider)" }
    }

    private var ai: some View {
        let since = Date().addingTimeInterval(-86_400)
        let rows = AIWatch.perProcessMatrix(model.connectionTotals, since: since)
            .map { AIRow(process: $0.process, provider: $0.provider, sent: $0.bytesOut, received: $0.bytesIn, count: $0.contacts) }
            .filter { found([$0.process, $0.provider]) }
        return ListTable(rows, name: "aiProviders", label: "AI providers", columns: [
            OutlineColumn(id: "app", title: "App", ideal: 220, min: 100, order: KeyPathComparator(\.process)) { .text($0.process, help: $0.process) },
            OutlineColumn(id: "provider", title: "AI provider", ideal: 220, min: 100, order: KeyPathComparator(\.provider)) { .text($0.provider, help: $0.provider) },
            OutlineColumn(id: "connections", title: "Connections", ideal: 96, order: KeyPathComparator(\.count)) { .text(Formatting.count($0.count)) },
            OutlineColumn(id: "sent", title: "Sent", ideal: 90, order: KeyPathComparator(\.sent)) { .text(Formatting.bytes($0.sent)) },
            OutlineColumn(id: "received", title: "Received", ideal: 90, order: KeyPathComparator(\.received)) { .text(Formatting.bytes($0.received)) },
        ], fill: "app", selection: $aiRowID.asSet()) { ids in
            if let row = rows.first(where: { ids.contains($0.id) }), let target = containTarget(row.process) {
                Button("Contain This Agent…") { containing = target }
            }
        }
        .overlay {
            if rows.isEmpty { ContentUnavailableView("No AI Connections Recorded", systemImage: "sparkles") }
        }
    }

    private func containTarget(_ process: String) -> ContainTarget? {
        model.agentRef(named: process).map { ContainTarget(agent: $0.agent, known: $0.known) }
    }

    @ViewBuilder private var inspector: some View {
        if pane == .listening, let service = model.localServices.first(where: { $0.id == serviceID }) {
            serviceDetail(service)
        } else if pane == .mcp, let server = model.mcpServers.first(where: { $0.id == serverID }) {
            serverDetail(server)
        } else {
            ContentUnavailableView("Nothing Selected", systemImage: "sidebar.trailing")
        }
    }

    private func serviceDetail(_ service: LocalService) -> some View {
        Form {
            Section(service.name) {
                LabeledContent("Port", value: String(service.port))
                LabeledContent("Bound to", value: service.addresses.map { $0 == "*" ? "Every interface" : $0 }.joined(separator: ", "))
                LabeledContent("Program", value: "\(service.process), PID \(service.pid)")
                Text(service.command).font(.egMonoSmall).textSelection(.enabled)
            }
            if let flaws = model.flaws(of: service) { Section("Version") { ProgramFlawsRows(flaws: flaws) } }
            Section("Connected now") {
                if service.clients.isEmpty { Text("Nobody.").foregroundStyle(.secondary) }
                ForEach(service.clients) { client in
                    HStack {
                        Text(client.process.map { "\($0), this Mac" } ?? "\(client.address) port \(String(client.port))")
                            .textSelection(.enabled)
                        Spacer()
                        if client.fromNetwork {
                            Button("Block") {
                                if model.blockIncoming(to: service, from: client.address) { note = "Rule added for \(client.address)" }
                            }
                            .help("Deny connections from \(client.address) to \(service.process)")
                        }
                    }
                }
            }
            if let seen = model.seenClients[service.id], !seen.isEmpty {
                Section("Seen since launch") {
                    ForEach(seen.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(20), id: \.key) { item in
                        LabeledContent(item.key) { Text(item.value, format: .dateTime.hour().minute().second()) }
                    }
                }
            }
            Section("Models") {
                switch model.modelAnswers[service.id] {
                case .models(let names):
                    if names.isEmpty { Text("The server lists no models.").foregroundStyle(.secondary) }
                    ForEach(names, id: \.self) { Text($0).textSelection(.enabled) }
                case .needsKey: Text("The server asks for a key.").foregroundStyle(.secondary)
                case .notAModelServer: Text("It does not answer like a model server.").foregroundStyle(.secondary)
                case nil: EmptyView()
                }
                Button("Ask for Models") { Task { await model.askForModels(service) } }
                    .help("Send one request to http://127.0.0.1:\(String(service.port))/v1/models on this Mac")
            }
            Section("Actions") {
                Button("Block All Incoming to \(service.process)") {
                    if model.blockIncoming(to: service) { note = "Rule added for \(service.process)" }
                }
                .help("Deny every incoming connection to this program")
                if let path = AppIdentityResolver.executablePath(pid: service.pid) {
                    Button("Reveal Program in Finder") {
                        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
                    }
                    .help(path)
                }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }

    private func serverDetail(_ server: MCPServer) -> some View {
        Form {
            Section(server.name) {
                LabeledContent("Used by", value: server.client)
                if let project = server.project { LabeledContent("Project") { Text(project).textSelection(.enabled) } }
                Text(server.launch).font(.egMonoSmall).textSelection(.enabled)
                if !server.environmentKeys.isEmpty {
                    LabeledContent("Environment", value: server.environmentKeys.joined(separator: ", "))
                }
            }
            MCPConnectionsSection(server: server)
            Section("Actions") {
                Button("Reveal Settings File") {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: server.file)])
                }
                .help(server.file)
                if let host = server.host, !server.isLocalURL {
                    Button("Block \(host)") {
                        model.blockHost(host)
                        note = "Rule added for \(host)"
                    }
                    .help("Deny every app's connections to this remote server")
                }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }
}
