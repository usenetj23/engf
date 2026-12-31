import Foundation
import ENGFCore

nonisolated struct LocalModelReport {
    static let ranges: [TrafficRange] = [.h24, .d7, .d30]

    struct Client: Identifiable {
        var app: AppIdentity
        var lastSeen: Date
        var total: LocalModels.Total?
        var id: String { app.id }
    }

    struct Links {
        static let maximum = 50
        var clients: [String: Client] = [:], servers: [String: Client] = [:]

        mutating func note(clients: [Client], servers: [Client]) {
            self.clients = Self.adding(clients, to: self.clients)
            self.servers = Self.adding(servers, to: self.servers)
        }

        private static func adding(_ new: [Client], to known: [String: Client]) -> [String: Client] {
            let all = known.merging(new.map { ($0.id, $0) }) { $1 }
            guard all.count > maximum else { return all }
            return Dictionary(uniqueKeysWithValues: all.sorted { ($1.value.lastSeen, $0.key) < ($0.value.lastSeen, $1.key) }.prefix(maximum).map { $0 })
        }
    }

    struct Row: Identifiable {
        var model: LocalModel
        var total: LocalModels.Total?
        var servers: [LocalModels.Server] = []
        var ports: [LocalModels.Port] = []
        var clients: [Client] = []
        var localServers: [Client] = []
        var rules: [UUID] = []
        var id: LocalModel.ID { model.id }
    }

    var range: TrafficRange
    var rows: [Row]
    var recorded: Int
    var parts: Int
    var since: Date?
    var bytesSince: Date?

    var recordedText: String {
        range == .h24 ? tr("\(recorded) of \(parts) hours") : tr("\(recorded) of \(parts) days")
    }

    var periodText: String {
        range == .h24 ? tr("\(range.title), traffic recorded in \(recorded) of \(parts) hours") : tr("\(range.title), traffic recorded in \(recorded) of \(parts) days")
    }
}

extension LocalModelReport.Row {
    static var notTold: String { tr("Not told apart") }
    static var nothing: String { tr("Nothing seen") }

    private func text(_ amount: (LocalModels.Total) -> String, isSeen: (LocalModels.Total) -> Bool) -> String {
        guard model.isExact else { return Self.notTold }
        guard let total, isSeen(total) else { return Self.nothing }
        return amount(total)
    }

    var sentText: String { text({ Formatting.bytes($0.sent) }, isSeen: { $0.servers > 0 }) }
    var receivedText: String { text({ Formatting.bytes($0.received) }, isSeen: { $0.servers > 0 }) }
    var localSentText: String { text({ Formatting.bytes($0.localSent) }, isSeen: { $0.localServers > 0 }) }
    var localReceivedText: String { text({ Formatting.bytes($0.localReceived) }, isSeen: { $0.localServers > 0 }) }
    var blockedText: String {
        text({ $0.isAtLeast ? tr("At least \(Formatting.count($0.blocked))") : Formatting.count($0.blocked) }, isSeen: { $0.blocked > 0 })
    }
    nonisolated var programText: String { (model.script ?? model.place).split(separator: "/").last.map(String.init) ?? model.place }
}
