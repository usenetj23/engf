import SwiftUI
import ENGFCore

struct RevertWindowBanner: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        if let window = model.revertWindow {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                HStack(spacing: Theme.Spacing.m) {
                    Image(systemName: "clock.arrow.circlepath").foregroundStyle(Theme.attention).accessibilityHidden(true)
                    Text("Keep \(RiskyChange.titles(window.kinds))? It is put back in \(RevertCountdown.text(model.revertSecondsLeft(at: context.date) ?? 0)) unless you keep it.")
                        .font(.callout).frame(maxWidth: .infinity, alignment: .leading)
                    Button("Revert Now") { model.revertRiskyChange() }
                        .help("Put back the earlier setting now. Works while Settings are locked.")
                    Button("Keep Changes") { model.keepRiskyChange() }
                        .buttonStyle(.borderedProminent)
                        .help("Keep the change. Until you do, it is put back by itself at the deadline, even if eNGF is closed.")
                }
            }
            .padding(.horizontal, Theme.Spacing.m).padding(.vertical, Theme.Spacing.s)
            .background(Theme.attention.opacity(0.12), in: RoundedRectangle(cornerRadius: Theme.Radius.small, style: .continuous))
            .padding([.horizontal, .top], Theme.Spacing.s)
            .accessibilityElement(children: .contain)
        }
    }
}

struct MenuBarRevertStrip: View {
    @Environment(AppModel.self) private var model

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { context in
            HStack(spacing: MenuBarMetrics.spacing) {
                SymbolTile(symbol: "clock.arrow.circlepath", color: Theme.attention, size: 28)
                VStack(alignment: .leading, spacing: 0) {
                    Text("Keep changes?").font(.callout.weight(.semibold)).lineLimit(1)
                    Text("Put back in \(RevertCountdown.text(model.revertSecondsLeft(at: context.date) ?? 0))")
                        .font(.caption).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Button("Revert") { model.revertRiskyChange() }
                    .help("Put back the earlier setting now")
                Button("Keep") { model.keepRiskyChange() }
                    .buttonStyle(.borderedProminent)
                    .help("Keep \(model.revertWindow.map { RiskyChange.titles($0.kinds) } ?? "the change")")
            }
            .padding(.horizontal, Theme.Spacing.panel)
            .panelBackground(height: MenuBarMetrics.header)
        }
        .frame(height: MenuBarMetrics.header)
        .accessibilityElement(children: .contain)
        .accessibilityLabel("Keep changes")
    }
}

enum RevertCountdown {
    static func text(_ seconds: Int) -> String {
        String(format: "%d:%02d", seconds / 60, seconds % 60)
    }
}
