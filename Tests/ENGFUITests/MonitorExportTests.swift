import Foundation
import SwiftUI
import Testing
import ENGFCore
@testable import ENGFUI

@MainActor
@Suite("Monitor export")
struct MonitorExportTests {
    private func server(_ name: String) -> MonitorRow {
        let c = Connection(app: AppIdentity(name: "curl", path: "/usr/bin/curl", signing: .apple),
                           endpoint: Endpoint(host: name, ip: "192.0.2.1", port: 443, transport: .tcp), bytesSent: 2048,
                           verdict: Verdict(action: .allow, source: .modeDefault(.silentAllow), reason: "Silent Allow"))
        return MonitorRow(.init(id: c.id, kind: .server, grouping: .apps, title: name, subtitle: nil, app: c.app, countryCode: nil,
                          verdict: .allowed, location: "Poland", port: 443, portText: "443", sent: 2048, received: 0,
                          lastSeen: c.lastSeen, isLive: false, isIncoming: false, childCount: 0, shared: SharedConnection(c)))
    }

    @Test("CSV has every column and raw byte counts")
    func csv() {
        let table = MonitorExport.table(of: [server("example.com")], columns: MonitorExport.Column.allCases, raw: true)

        #expect(table.headers.count == MonitorExport.Column.allCases.count)
        #expect(table.rows.count == 1)
        #expect(table.rows[0].contains("example.com"))
        #expect(table.rows[0].contains("2048"))
    }

    @Test("a name that a spreadsheet would run as a formula is quoted off")
    func formula() {
        let csv = MonitorExport.table(of: [server("=cmd")], columns: [.server], raw: true).csv

        #expect(csv == "Server\r\n'=cmd\r\n")
    }

    @Test("print follows the shown columns")
    func visibility() {
        var layout = ColumnLayout()
        layout.shown["sent"] = false
        layout.shown["address"] = true

        let shown = MonitorExport.Column.shown(layout, features: FeatureAvailability())

        #expect(shown.contains(.server))
        #expect(shown.contains(.address))
        #expect(!shown.contains(.sent))
        #expect(!shown.contains(.path))
        #expect(!shown.contains(.location))
    }

    @Test("columns whose feature is off are left out of exports, and come back when it is on")
    func featureColumns() {
        var layout = ColumnLayout()
        for id in ["owner", "reputation", "applicationProtocol", "location"] { layout.shown[id] = true }

        let off = MonitorExport.Column.shown(layout, features: FeatureAvailability())
        let on = MonitorExport.Column.shown(layout, features: FeatureAvailability(reputation: true, owner: true, locations: true, inspection: true))

        #expect(off.allSatisfy { ![.owner, .reputation, .applicationProtocol, .location].contains($0) })
        #expect([.owner, .reputation, .applicationProtocol, .location].allSatisfy(on.contains))
    }

    @Test("the rule ID column is hidden until chosen")
    func ruleIDNotDefault() {
        #expect(!MonitorExport.Column.ruleID.isShownByDefault)
        #expect(MonitorExport.Column.shown(ColumnLayout(), features: FeatureAvailability()).contains(.ruleID) == false)
    }

    @Test("traffic CSV is protected against formulas too")
    func trafficFields() {
        #expect(TrafficExporter.field("=1+1") == "'=1+1")
    }
}
