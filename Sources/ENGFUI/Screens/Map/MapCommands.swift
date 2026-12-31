import SwiftUI

public struct MapCommands: Commands {
    @FocusedBinding(\.mapConnectionsPanelOpen) private var isPanelOpen

    public init() {}

    public var body: some Commands {
        CommandGroup(after: .sidebar) { panelItem }
    }

    private var panelItem: some View {
        Button(isPanelOpen == true ? tr("Hide Connections Panel") : tr("Show Connections Panel")) {
            withAnimation(.smooth(duration: 0.25)) { isPanelOpen?.toggle() }
        }
        .keyboardShortcut("y", modifiers: [.command, .shift])
        .disabled(isPanelOpen == nil)
    }
}

extension FocusedValues {
    @Entry public var mapConnectionsPanelOpen: Binding<Bool>?
}
