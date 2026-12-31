import SwiftUI
import ENGFCore

struct ProcessChainText: View {
    let paths: [String]

    var body: some View {
        let names = paths.map(LogEntry.programName)
        let chevron = Text(Image(systemName: "chevron.left")).foregroundStyle(.secondary)
        names.dropFirst().reduce(Text(names.first ?? "")) { text, name in Text("\(text) \(chevron) \(name)") }
            .help(paths.joined(separator: "\n"))
            .accessibilityLabel(names.dropFirst().reduce(names.first ?? "") { tr("\($0), started from \($1)") })
    }
}
