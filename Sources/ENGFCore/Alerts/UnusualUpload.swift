import ENGFRust
import Foundation

public enum UnusualUpload {
    public static func findings(in ledger: TrafficLedger, now: Date, calendar: Calendar = .current) -> [SecurityAlert] {
        let today = calendar.startOfDay(for: now)
        let edges = (-59 ... 1).compactMap { calendar.date(byAdding: .day, value: $0, to: today) }
        let found = [edges.dropFirst(), edges.dropLast()].flatMap { ledger.unusualUploads(edges: Array($0)).sorted { $0.sent > $1.sent } }
        var seen: Set<String> = []
        return found.compactMap { upload in
            guard upload.start >= now.addingTimeInterval(-86_400), upload.start <= now, let app = ledger.apps[upload.appID],
                  app.id != AppIdentity.kernel.id, seen.insert(app.name).inserted else { return nil }
            let (sent, usual, most) = Localization.inEnglish { (Formatting.bytes(upload.sent), Formatting.bytes(upload.usual), Formatting.bytes(upload.most)) }
            return SecurityAlert(kind: .unusualUpload, severity: .warning,
                                 message: stored("\(app.name) sent \(sent) in one day. Its usual day was \(usual), its highest \(most)"),
                                 entity: "app:\(app.name)", appNames: [app.name], occurredAt: upload.start)
        }
    }
}
