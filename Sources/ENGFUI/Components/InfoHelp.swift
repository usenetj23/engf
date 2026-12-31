import SwiftUI

private struct InfoHelp: ViewModifier {
    let short: String
    let more: String
    @State private var isShown = false

    func body(content: Content) -> some View {
        HStack(spacing: Theme.Spacing.s) {
            content.help(short)
            Button {
                isShown.toggle()
            } label: {
                Image(systemName: "info.circle")
            }
            .buttonStyle(.borderless)
            .foregroundStyle(.secondary)
            .accessibilityLabel(tr("More Information"))
            .help(short)
            .popover(isPresented: $isShown, arrowEdge: .bottom) {
                Text(more)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: 320, alignment: .leading)
                    .padding(Theme.Spacing.l)
            }
        }
    }
}

extension View {
    func infoHelp(_ short: String, more: String) -> some View {
        modifier(InfoHelp(short: short, more: more))
    }
}
