import SwiftUI
import AppKit
import ENGFCore

struct SigningStyle {
    let symbol: String
    let color: Color
    let label: String
    let rank: Int

    init(_ signing: CodeSigning) {
        switch signing.kind {
        case .appleSystem:
            (symbol, color, label, rank) = ("lock.shield.fill", Theme.accent, "Apple", 0)
        case .developerID:
            (symbol, color, label, rank) = ("checkmark.shield.fill", Theme.allowed, signing.signerName ?? "Developer ID", 1)
        case .adHoc:
            (symbol, color, label, rank) = ("exclamationmark.shield.fill", Theme.attention, tr("Ad-hoc"), 2)
        case .unsigned:
            (symbol, color, label, rank) = ("xmark.shield.fill", Theme.denied, tr("Unsigned"), 3)
        }
    }
}

struct SigningLabel: View {
    let signing: CodeSigning

    var body: some View {
        let style = SigningStyle(signing)
        Label {
            Text(style.label).lineLimit(1)
        } icon: {
            Image(systemName: style.symbol).foregroundStyle(style.color)
        }
        .help(signing.summary)
        .accessibilityLabel(signing.summary)
    }
}

enum FinderReveal {
    static func exists(_ path: String) -> Bool { FileManager.default.fileExists(atPath: path) }

    @discardableResult
    static func reveal(path: String) -> Bool {
        guard exists(path) else { return false }
        NSWorkspace.shared.activateFileViewerSelecting([URL(fileURLWithPath: path)])
        return true
    }
}
