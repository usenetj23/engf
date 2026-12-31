import Foundation

extension Store {

    public func save(trafficRows rows: [TrafficLedger.Row]) throws { try db.write(.traffic, .written { $0.traffic(rows) }) }

    func trafficRows() throws -> [TrafficLedger.Row] {
        try db.read(.traffic) { reader in
            guard let app = reader.text(), let resolution = reader.whole(), let start = reader.whole(), let received = reader.whole(), let sent = reader.whole(),
                  let connections = reader.whole(), let denied = reader.whole() else { return nil }
            return .init(resolution: TrafficResolution(rawValue: resolution) ?? .minute, bucketStart: start, appID: app,
                         cell: .init(bytesIn: UInt64(max(0, received)), bytesOut: UInt64(max(0, sent)), connections: connections, denied: denied))
        }
    }

    public func save(flowRows rows: [FlowTraffic.Row]) throws {
        try db.write(.flows, .written {
            $0.list(rows) { wire, row in
                wire.number(Int64(row.resolution.rawValue))
                wire.number(Int64(row.start))
                for number in [row.flow, row.received, row.sent] { wire.number(number) }
                wire.number(Int64(row.opened))
            }
        })
    }

    public func flowRows() throws -> [FlowTraffic.Row] { FlowTraffic.rows(try db.read(.flows)) }

    public func pruneFlowRows(before cutoffs: [TrafficResolution: Int]) throws { try db.write(.pruneFlows, .written { $0.cutoffs(cutoffs) }) }


    public func clearHistory() throws { try db.write(.clear) }

    public func deleteHistory(of connections: [Connection]) throws {
        guard !connections.isEmpty else { return }
        try db.write(.forget, .written {
            $0.list(connections) { wire, connection in
                for text in [connection.id, connection.app.id, connection.endpoint.displayHost, connection.endpoint.transport.rawValue, connection.direction.rawValue] {
                    wire.exactText(text)
                }
                wire.number(Int64(connection.servicePort))
            }
        })
    }

    public func pruneHistory(now: Date, connectionRetentionDays: Int, ledgerCutoffs: [TrafficResolution: Int],
                             rolledUp rows: [TrafficLedger.Row] = []) throws {
        try db.write(.prune, .written {
            $0.traffic(rows)
            $0.real(now.addingTimeInterval(-Double(max(1, connectionRetentionDays)) * 86_400).timeIntervalSince1970)
            $0.cutoffs(ledgerCutoffs)
            $0.number(Int64(LogEntry.maximumKept))
        })
    }


    public func append(log entries: [LogEntry]) throws {
        try db.write(.entries, .written {
            $0.list(entries) { wire, e in
                wire.real(e.at.timeIntervalSince1970)
                for text in [e.appID, e.appName, e.action.rawValue, e.host, e.ip] { wire.exactText(text) }
                wire.number(Int64(e.port))
                for text in [e.transport.rawValue, e.direction.rawValue, e.interface, e.country, e.reason] { wire.exactText(text) }
                wire.number(Int64(e.pid))
                wire.number(Int64(e.localPort))
                for text in [e.ruleID?.uuidString ?? "", e.bundleID, e.path, e.signature] { wire.exactText(text) }
                wire.number(e.userID.map { Int64($0) } ?? -1)
                wire.exactText(e.startedBy)
                for text in [e.route?.kind.rawValue, e.route?.target, e.route?.ruleID?.uuidString] { wire.optionalExactText(text) }
                wire.exactText(LogEntry.chainText(e.startedFrom))
            }
        })
    }

    public func logEntries(_ query: LogQuery, since: Date, until: Date = .distantFuture, limit: Int = 1000, offset: Int = 0) throws -> [LogEntry] {
        let needle = query.text.trimmingCharacters(in: .whitespaces)
        let pattern = needle.isEmpty ? nil : "%" + needle.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "%", with: "\\%").replacingOccurrences(of: "_", with: "\\_") + "%"
        let prefixes = InspectionReport.dropReasonPrefixes
        precondition(prefixes.count == 4, "the log statement binds four drop reasons")
        return try db.read(.entries, .written {
            $0.real(since.timeIntervalSince1970)
            $0.optionalExactText(query.action?.rawValue)
            $0.optionalExactText(pattern)
            $0.number(Int64(limit))
            $0.number(Int64(offset))
            for field in [LogField.application, .host, .address, .port, .transport, .direction, .country, .interface, .reason] {
                $0.optionalExactText(query.bound(field))
            }
            $0.real(until.timeIntervalSince1970)
            $0.flag(query.routed)
            for prefix in prefixes { $0.optionalExactText(query.droppedByInspection ? prefix : nil) }
        }) { $0.logEntry() }
    }

    public func logEntries(after seq: Int64, limit: Int) throws -> [LogEntry] {
        try db.read(.entriesAfter, .written { $0.number(seq); $0.number(Int64(limit)) }) { $0.logEntry() }
    }

    public func setRoute(_ outcome: RouteOutcome, appID: String, host: String, transport: TransportProtocol,
                         direction: TrafficDirection, port: UInt16, since: Date = .distantPast, now: Date = Date()) throws {
        try db.write(.route, .written {
            $0.exactText(outcome.kind.rawValue)
            $0.exactText(outcome.target)
            $0.optionalExactText(outcome.ruleID?.uuidString)
            for text in [appID, host, transport.rawValue, direction.rawValue] { $0.exactText(text) }
            $0.number(Int64(port))
            $0.real(since.timeIntervalSince1970)
            $0.real(now.timeIntervalSince1970)
        })
    }

    public func latestLogSeq() throws -> Int64 { try db.read(.latestEntry) { $0.number(Int64.self) }.first ?? 0 }

    public func refresh(_ index: LogIndex, last: Date?) throws { try db.refresh(index, last: last) }

    public func pruneLog(before cutoff: Date, keeping: Int = LogEntry.maximumKept) throws {
        try db.write(.pruneLog, .written { $0.real(cutoff.timeIntervalSince1970); $0.number(Int64(keeping)) })
    }
}

private extension RuleWire {
    mutating func traffic(_ rows: [TrafficLedger.Row]) {
        list(rows) { wire, row in
            wire.number(Int64(row.resolution.rawValue))
            wire.number(Int64(row.bucketStart))
            wire.exactText(row.appID)
            wire.number(row.cell.bytesIn)
            wire.number(row.cell.bytesOut)
            wire.number(Int64(row.cell.connections))
            wire.number(Int64(row.cell.denied))
        }
    }

    mutating func cutoffs(_ cutoffs: [TrafficResolution: Int]) {
        list(cutoffs) { $0.number(Int64($1.key.rawValue)); $0.number(Int64($1.value)) }
    }
}

private extension WireReader {
    mutating func logEntry() -> LogEntry? {
        guard let seq = number(Int64.self), let user = number(Int64.self), let pid = whole(), let port = whole(), let localPort = whole(), let at = real() else { return nil }
        var texts: [String?] = []
        for _ in 0..<LogIndex.textCount {
            guard let text = optionalText() else { return nil }
            texts.append(text)
        }
        return LogEntry(id: seq, at: at, user: user, pid: Int32(clamping: pid), port: UInt16(clamping: port), localPort: UInt16(clamping: localPort), texts: texts)
    }
}

extension LogEntry {
    init(id: Int64, at: Double, user: Int64, pid: Int32, port: UInt16, localPort: UInt16, texts: [String?]) {
        func text(_ index: Int) -> String { texts[index] ?? "" }
        self.init(id: id, at: Date(timeIntervalSince1970: at), appID: text(0), appName: text(1), action: RuleAction(rawValue: text(2)) ?? .deny, host: text(3),
                  ip: text(4), port: port, transport: TransportProtocol(rawValue: text(5)) ?? .tcp, direction: TrafficDirection(rawValue: text(6)) ?? .outgoing,
                  interface: text(7), country: text(8), reason: text(9), pid: pid, localPort: localPort, ruleID: UUID(uuidString: text(10)),
                  bundleID: text(11), path: text(12), signature: text(13), userID: user < 0 ? nil : UInt32(clamping: user), startedBy: text(14),
                  route: RouteOutcome(storedKind: texts[15], target: texts[16], ruleID: texts[17]), startedFrom: LogEntry.chain(text(18)))
    }
}
