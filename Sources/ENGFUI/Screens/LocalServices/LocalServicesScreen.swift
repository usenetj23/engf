import SwiftUI
import AppKit
import ENGFCore

struct LocalServicesScreen: View {
    @Environment(AppModel.self) private var model

    enum Pane: String, CaseIterable {
        case listening, sockets, models, mcp, ai

        var title: String {
            switch self {
            case .listening: tr("Listening")
            case .sockets: tr("Sockets")
            case .models: tr("Local Models")
            case .mcp: tr("MCP Servers")
            case .ai: tr("AI Connections")
            }
        }

        static func offered(hasModels: Bool, hasServers: Bool, hasAIConnections: Bool, current: Pane) -> [Pane] {
            allCases.filter { pane in
                switch pane {
                case .listening, .sockets: true
                case .models: hasModels || current == .models
                case .mcp: hasServers || current == .mcp
                case .ai: hasAIConnections || current == .ai
                }
            }
        }

        func kept(hasModels: Bool, hasServers: Bool, hasAIConnections: Bool) -> Pane {
            Self.offered(hasModels: hasModels, hasServers: hasServers, hasAIConnections: hasAIConnections, current: .listening).contains(self) ? self : .listening
        }
    }
    enum Transport: String, CaseIterable {
        case all = "All", tcp = "TCP", udp = "UDP"
        var title: String { self == .all ? tr("All") : rawValue }
    }

    private static let refresh = Duration.seconds(3)

    @State private var pane: Pane
    @State private var serviceID: LocalService.ID?
    @State private var serverID: MCPServer.ID?
    @State private var showInspector = true
    @State private var note: String?
    @State private var aiRowID: String?
    @State private var modelID: LocalModel.ID?
    @State private var modelRange = TrafficRange.d7
    @State private var containing: ContainTarget?
    @State private var transport = Transport.all
    @State private var hideListening = false
    @State private var hideLoopback = false
    @State private var socketID: LocalSocket.ID?
    @State private var hasModels = false
    @State private var hasServers = false
    @State private var hasAIConnections = false

    init(pane: Pane = .listening, modelID: LocalModel.ID? = nil) {
        _pane = State(initialValue: pane)
        _modelID = State(initialValue: modelID)
    }

    private var needle: String { model.searchText.trimmingCharacters(in: .whitespaces) }

    private func found(_ texts: [String]) -> Bool {
        needle.isEmpty || texts.contains { $0.localizedCaseInsensitiveContains(needle) }
    }

    private var services: [LocalService] {
        let found = model.localServices.filter { found([$0.name, shown($0.name), $0.process, String($0.port), $0.command, $0.kind.rawValue, $0.kind.title]) }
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
            case .models: LocalModelsPane(selection: $modelID, isFound: found)
            case .mcp: mcp
            case .ai: ai
            }
        }
        .navigationTitle(Route.localServices.title)
        .navigationSubtitle(subtitle)
        .toolbar {
            ToolbarItem {
                Picker(tr("View"), selection: $pane) {
                    ForEach(Pane.offered(hasModels: hasModels, hasServers: hasServers, hasAIConnections: hasAIConnections, current: pane), id: \.self) {
                        Text($0.title).tag($0)
                    }
                }
                .pickerStyle(.segmented)
                .help(tr("Listening programs, every socket, AI models on this Mac, MCP servers or connections to AI providers"))
            }
            if pane == .models {
                ToolbarItem {
                    Picker(tr("Period"), selection: $modelRange) {
                        ForEach(LocalModelReport.ranges) { Text($0.label).tag($0) }
                    }
                    .pickerStyle(.segmented)
                }
            }
            if hasServers || hasAIConnections {
                ToolbarItem {
                    Button(tr("Export AI Inventory…"), systemImage: "square.and.arrow.up") { Task { await model.exportAIInventory() } }
                        .help(tr("Save the AI agents found, their MCP servers, providers contacted and rules as a JSON file. Nothing leaves this Mac."))
                }
            }
            if pane == .ai {
                ToolbarItem {
                    Button(tr("Contain This Agent…"), systemImage: "lock.shield") {
                        if let process = aiRowID?.split(separator: "|").first.map(String.init) { containing = containTarget(process) }
                    }
                    .disabled(aiRowID.flatMap { $0.split(separator: "|").first.map(String.init) }.flatMap(containTarget) == nil)
                    .help(tr("Limit the selected AI agent, and every program it starts, to its provider and the servers you tick"))
                }
            }
            ToolbarItem {
                Button(tr("Refresh"), systemImage: "arrow.clockwise") {
                    Task {
                        await model.reloadMCPServers()
                        await model.refreshLocalServices()
                        await model.refreshLocalModels(modelRange)
                    }
                }
                .help(tr("Read the ports and settings files again"))
            }
            ToolbarItem {
                Button(tr("Inspector"), systemImage: "sidebar.trailing") { showInspector.toggle() }
                    .help(tr("Show or hide details of the selection"))
            }
        }
        .sheet(item: $containing) { ContainAgentSheet(agent: $0.agent, known: $0.known) }
        .columnInspector(isPresented: $showInspector, width: .detail) {
            inspector
        }
        .onChange(of: pane) { if pane == .models { Task { await model.refreshLocalModels(modelRange) } } }
        .onChange(of: modelRange) { Task { await model.refreshLocalModels(modelRange) } }
        .task {
            await model.reloadMCPServers()
            while !Task.isCancelled {
                let before = model.localServices
                await model.refreshLocalServices()
                if pane == .models || model.localModels == nil || before != model.localServices { await model.refreshLocalModels(modelRange) }
                await model.refreshServiceFlaws()
                notePanes()
                try? await Task.sleep(for: Self.refresh)
            }
        }
    }

    private func notePanes() {
        hasModels = model.localModels?.rows.isEmpty == false
        hasServers = !model.mcpServers.isEmpty || !model.mcpProblems.isEmpty
        hasAIConnections = !AIWatch.perProcessMatrix(model.connectionTotals, since: Date().addingTimeInterval(-86_400)).isEmpty
        pane = pane.kept(hasModels: hasModels, hasServers: hasServers, hasAIConnections: hasAIConnections)
    }

    private var subtitle: String {
        switch pane {
        case .listening: tr("\(model.localServices.count) listening ports of your programs")
        case .sockets: tr("\(model.localSockets.count) sockets of your programs")
        case .models: model.localModels?.periodText ?? modelRange.title
        case .mcp: model.runningMCP.map { tr("\(model.mcpServers.count) configured, \($0.count) seen running") } ?? tr("\(model.mcpServers.count) configured, running programs not readable")
        case .ai: tr("Last 24 hours")
        }
    }

    private var listening: some View {
        ListTable(services, name: "localServices", label: tr("Listening services"), columns: [
            OutlineColumn(id: "service", title: tr("Service"), ideal: 180, min: 120, order: KeyPathComparator(\.name)) { .text(shown($0.name), help: $0.command) },
            OutlineColumn(id: "kind", title: tr("Kind"), ideal: 110, min: 80, order: KeyPathComparator(\.kind.rawValue)) { .text($0.kind == .other ? "" : $0.kind.title) },
            OutlineColumn(id: "port", title: tr("Port"), ideal: 60, order: KeyPathComparator(\.port)) { .text(String($0.port)) },
            OutlineColumn(id: "version", title: tr("Version"), ideal: 90, min: 60, order: nil) { service in
                let flaws = model.flaws(of: service)
                return .text(flaws.map { $0.program.version ?? tr("Unknown") } ?? "", color: flaws?.isWarning == true ? NSColor(Theme.attention) : .labelColor, help: flaws?.note)
            },
            OutlineColumn(id: "reachable", title: tr("Reachable"), ideal: 120, min: 90, order: nil) {
                .text($0.reachableFromNetwork ? tr("From the network") : tr("This Mac only"), color: $0.reachableFromNetwork ? NSColor(Theme.attention) : .secondaryLabelColor)
            },
            OutlineColumn(id: "clients", title: tr("Connected now"), ideal: 220, min: 120, order: nil) { service in
                let names = Set(service.clients.map(\.label)).sorted().joined(separator: ", ")
                return .text(names, help: names)
            },
            OutlineColumn(id: "pid", title: tr("PID"), ideal: 60, order: KeyPathComparator(\.pid)) { .text(String($0.pid)) },
        ], fill: "clients", selection: $serviceID.asSet())
        .overlay {
            if services.isEmpty { ContentUnavailableView(tr("Nothing Listening"), systemImage: "server.rack") }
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
                Picker(tr("Protocol"), selection: $transport) {
                    ForEach(Transport.allCases, id: \.self) { Text($0.title).tag($0) }
                }
                .pickerStyle(.segmented)
                .fixedSize()
                .help(tr("Show TCP, UDP or both"))
                Toggle(tr("Hide listening"), isOn: $hideListening).help(tr("Leave out sockets that only wait"))
                Toggle(tr("Hide loopback"), isOn: $hideLoopback).help(tr("Leave out connections that stay on this Mac"))
                Spacer()
                Text(tr("\(rows.count) sockets")).foregroundStyle(.secondary)
            }
            .padding(Theme.Spacing.s)
            ListTable(rows, name: "localSockets", label: tr("Sockets"), columns: socketColumns(names), fill: "name", sortedBy: KeyPathComparator(\.process), selection: $socketID.asSet()) { ids in
                if let socket = rows.first(where: { ids.contains($0.id) }), let address = socket.remoteAddress {
                    CaptureDestinationMenu(host: names[address], address: address, port: socket.remotePort)
                }
            }
        }
    }

    private func socketColumns(_ names: [String: String]) -> [OutlineColumn<LocalSocket>] {
        [
            OutlineColumn(id: "name", title: tr("Name"), ideal: 160, min: 100, order: KeyPathComparator(\.process)) { .text($0.process, help: $0.process) },
            OutlineColumn(id: "pid", title: tr("PID"), ideal: 60, order: KeyPathComparator(\.pid)) { .text(String($0.pid)) },
            OutlineColumn(id: "protocol", title: tr("Protocol"), ideal: 66, order: KeyPathComparator(\.transport)) { .text($0.isIPv6 ? "\($0.transport)6" : $0.transport) },
            OutlineColumn(id: "localAddress", title: tr("Local address"), ideal: 130, min: 90, order: KeyPathComparator(\.localAddress)) { .text($0.localAddress, help: $0.localAddress) },
            OutlineColumn(id: "localPort", title: tr("Local port"), ideal: 76, order: KeyPathComparator(\.localPort)) { .text($0.localPort == 0 ? "" : String($0.localPort)) },
            OutlineColumn(id: "remoteAddress", title: tr("Remote address"), ideal: 130, min: 90, order: nil) { .text($0.remoteAddress ?? "", help: $0.remoteAddress) },
            OutlineColumn(id: "remotePort", title: tr("Remote port"), ideal: 84, order: nil) { .text($0.remotePort.map(String.init) ?? "") },
            OutlineColumn(id: "remoteHost", title: tr("Remote host"), ideal: 170, min: 90, order: nil) { socket in
                let name = socket.remoteAddress.flatMap { names[$0] } ?? ""
                return .text(name, help: name)
            },
            OutlineColumn(id: "remoteService", title: tr("Remote service"), ideal: 100, min: 60, order: nil) { .text($0.remotePort.flatMap(PortServices.name(for:)) ?? "") },
            OutlineColumn(id: "state", title: tr("State"), ideal: 90, min: 60, order: KeyPathComparator(\.state)) { .text($0.stateTitle) },
        ]
    }

    private var mcp: some View {
        ListTable(servers, name: "mcpServers", label: tr("MCP servers"), columns: [
            OutlineColumn(id: "server", title: tr("Server"), ideal: 150, min: 100, order: KeyPathComparator(\.name)) { .text($0.shownName, help: $0.shownName) },
            OutlineColumn(id: "client", title: tr("Used by"), ideal: 110, min: 80, order: KeyPathComparator(\.client)) { .text($0.client) },
            OutlineColumn(id: "type", title: tr("Type"), ideal: 100, order: nil) { .text($0.isRemote ? ($0.isLocalURL ? tr("Local address") : tr("Remote")) : tr("Program")) },
            OutlineColumn(id: "state", title: tr("State"), ideal: 70, order: nil) {
                guard !$0.disabled, let running = model.runningMCP else { return .text($0.disabled ? tr("Disabled") : tr("Not readable"), color: .secondaryLabelColor) }
                return .text(running.contains($0.id) ? tr("Running") : "", color: NSColor(Theme.allowed))
            },
            OutlineColumn(id: "launch", title: tr("Starts or connects to"), ideal: 320, min: 160, order: KeyPathComparator(\.launch)) {
                CellContent(parts: [.text($0.launch)], truncatesMiddle: true, help: $0.launch)
            },
        ], fill: "launch", selection: $serverID.asSet())
        .overlay {
            if servers.isEmpty { ContentUnavailableView(tr("No MCP Servers Found"), systemImage: "puzzlepiece.extension") }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) { MCPProblemsBar(problems: model.mcpProblems) }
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
        return ListTable(rows, name: "aiProviders", label: tr("AI providers"), columns: [
            OutlineColumn(id: "app", title: tr("App"), ideal: 220, min: 100, order: KeyPathComparator(\.process)) { .text($0.process, help: $0.process) },
            OutlineColumn(id: "provider", title: tr("AI provider"), ideal: 220, min: 100, order: KeyPathComparator(\.provider)) { .text($0.provider, help: $0.provider) },
            OutlineColumn(id: "connections", title: tr("Connections"), ideal: 96, order: KeyPathComparator(\.count)) { .text(Formatting.count($0.count)) },
            OutlineColumn(id: "sent", title: tr("Sent"), ideal: 90, order: KeyPathComparator(\.sent)) { .text(Formatting.bytes($0.sent)) },
            OutlineColumn(id: "received", title: tr("Received"), ideal: 90, order: KeyPathComparator(\.received)) { .text(Formatting.bytes($0.received)) },
        ], fill: "app", selection: $aiRowID.asSet()) { ids in
            if let row = rows.first(where: { ids.contains($0.id) }), let target = containTarget(row.process) {
                Button(tr("Contain This Agent…")) { containing = target }
            }
        }
        .overlay {
            if rows.isEmpty { ContentUnavailableView(tr("No AI Connections Recorded"), systemImage: "sparkles") }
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
        } else if pane == .models, let report = model.localModels, let row = report.rows.first(where: { $0.id == modelID }) {
            LocalModelDetail(row: row, report: report)
        } else {
            ContentUnavailableView(tr("Nothing Selected"), systemImage: "sidebar.trailing")
        }
    }

    private func serviceDetail(_ service: LocalService) -> some View {
        Form {
            Section(shown(service.name)) {
                LabeledContent(tr("Port"), value: String(service.port))
                LabeledContent(tr("Bound to"), value: service.addresses.map { $0 == "*" ? tr("Every interface") : $0 }.joined(separator: ", "))
                LabeledContent(tr("Program"), value: tr("\(service.process), PID \(String(service.pid))"))
                Text(service.isCommandReadable ? service.command : tr("Not readable")).font(.egMonoSmall).textSelection(.enabled)
            }
            if let flaws = model.flaws(of: service) { Section(tr("Version")) { ProgramFlawsRows(flaws: flaws) } }
            Section(tr("Connected now")) {
                if service.clients.isEmpty { Text(tr("Nobody.")).foregroundStyle(.secondary) }
                ForEach(service.clients) { client in
                    HStack {
                        Text(client.process.map { tr("\($0), this Mac") } ?? tr("\(client.address) port \(String(client.port))"))
                            .textSelection(.enabled)
                        Spacer()
                        if client.fromNetwork {
                            Button(tr("Block")) {
                                if model.blockIncoming(to: service, from: client.address) { note = tr("Rule added for \(client.address)") }
                            }
                            .help(tr("Deny connections from \(client.address) to \(service.process)"))
                        }
                    }
                }
            }
            if let seen = model.seenClients[service.id], !seen.isEmpty {
                Section(tr("Seen since launch")) {
                    ForEach(seen.sorted { ($1.value, $0.key) < ($0.value, $1.key) }.prefix(20), id: \.key) { item in
                        LabeledContent(item.key) { Text(item.value, format: .dateTime.hour().minute().second()) }
                    }
                }
            }
            Section(tr("Models")) {
                switch model.modelAnswers[service.id] {
                case .models(let names):
                    if names.isEmpty { Text(tr("The server lists no models.")).foregroundStyle(.secondary) }
                    ForEach(names, id: \.self) { Text($0).textSelection(.enabled) }
                case .needsKey: Text(tr("The server asks for a key.")).foregroundStyle(.secondary)
                case .notAModelServer: Text(tr("It does not answer like a model server.")).foregroundStyle(.secondary)
                case nil: EmptyView()
                }
                Button(tr("Ask for Models")) { Task { await model.askForModels(service) } }
                    .help(tr("Send one request to http://127.0.0.1:\(String(service.port))/v1/models on this Mac"))
            }
            Section(tr("Actions")) {
                Button(tr("Block All Incoming to \(service.process)")) {
                    if model.blockIncoming(to: service) { note = tr("Rule added for \(service.process)") }
                }
                .help(tr("Deny every incoming connection to this program"))
                if let path = AppIdentityResolver.executablePath(pid: service.pid) {
                    Button(tr("Reveal Program in Finder")) {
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
            Section(server.shownName) {
                LabeledContent(tr("Used by"), value: server.client)
                if let project = server.project { LabeledContent(tr("Project")) { Text(project).textSelection(.enabled) } }
                Text(server.launch).font(.egMonoSmall).textSelection(.enabled)
                if !server.environmentKeys.isEmpty {
                    LabeledContent(tr("Environment"), value: server.environmentKeys.joined(separator: ", "))
                }
            }
            MCPHintsSection(hints: server.hints)
            MCPConnectionsSection(server: server)
            Section(tr("Actions")) {
                Button(tr("Reveal Settings File")) {
                    NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: server.file)])
                }
                .help(server.file)
                if let host = server.host, !server.isLocalURL {
                    Button(tr("Block \(host)")) {
                        model.blockHost(host)
                        note = tr("Rule added for \(host)")
                    }
                    .help(tr("Deny every app's connections to this remote server"))
                }
                if let note { Text(note).foregroundStyle(.secondary) }
            }
        }
        .formStyle(.grouped)
    }
}
