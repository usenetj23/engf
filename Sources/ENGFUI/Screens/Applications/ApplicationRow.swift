import SwiftUI
import AppKit
import ENGFCore

nonisolated struct ApplicationRow: Identifiable, Hashable, Sendable {
    var id: String
    var name: String
    var signing: CodeSigning
    var signingRank: Int
    var ruleCount: Int
    var allowed: Int
    var denied: Int
    var sent: UInt64
    var received: UInt64
    var lastActivity: Date
    var hasActivity: Bool
    var isLive: Bool
    var offersOldTLS = false
    var lacksPostQuantum = false
}

enum ApplicationFilter: String, CaseIterable, Hashable, Identifiable {
    case all, withRules, denied, unsigned, oldTLS, noPostQuantum
    var id: String { rawValue }
    var title: String {
        switch self {
        case .all: "All"
        case .withRules: "With Rules"
        case .denied: "Denied Activity"
        case .unsigned: "Unsigned"
        case .oldTLS: "Old TLS"
        case .noPostQuantum: "No Post-Quantum"
        }
    }

    func includes(_ row: ApplicationRow) -> Bool {
        switch self {
        case .all: true
        case .withRules: row.ruleCount > 0
        case .denied: row.denied > 0
        case .unsigned: !row.signing.isVerified
        case .oldTLS: row.offersOldTLS
        case .noPostQuantum: row.lacksPostQuantum
        }
    }
}

extension CodeSigning {
    var shieldSymbol: String {
        switch kind {
        case .developerID: "checkmark.shield.fill"
        case .appleSystem: "lock.shield.fill"
        case .adHoc: "exclamationmark.shield.fill"
        case .unsigned: "xmark.shield.fill"
        }
    }
    var shieldColor: Color {
        switch kind {
        case .developerID: Theme.allowed
        case .appleSystem: Theme.accent
        case .adHoc: Theme.attention
        case .unsigned: Theme.denied
        }
    }
    var shortLabel: String {
        switch kind {
        case .developerID: signerName ?? "Developer ID"
        case .appleSystem: "Apple"
        case .adHoc: "Ad-hoc"
        case .unsigned: "Unsigned"
        }
    }
    var rank: Int {
        switch kind { case .appleSystem: 0; case .developerID: 1; case .adHoc: 2; case .unsigned: 3 }
    }
}

struct SigningLabel: View {
    let signing: CodeSigning
    var body: some View {
        Label {
            Text(signing.shortLabel).lineLimit(1)
        } icon: {
            Image(systemName: signing.shieldSymbol).foregroundStyle(signing.shieldColor)
        }
        .help(signing.summary)
        .accessibilityLabel(signing.summary)
    }
}

enum FinderReveal {
    @discardableResult
    static func reveal(path: String) -> Bool {
        guard FileManager.default.fileExists(atPath: path) else { return false }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
        return true
    }
}
