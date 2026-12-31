import SwiftUI

struct MenuBarPanel: View {
    @Environment(AppModel.self) private var model
    var isDetached = false

    private var showsEditor: Bool { model.isEditingWidgets && !model.isSettingsLocked }

    var body: some View {
        VStack(alignment: .leading, spacing: MenuBarMetrics.spacing) {
            top
            if showsEditor { editor } else { sections }
        }
        .padding(MenuBarMetrics.padding)
        .frame(width: MenuBarMetrics.width, height: MenuBarMetrics.height, alignment: .top)
        .background(Color(nsColor: .windowBackgroundColor).opacity(0.9))
        .onAppear(perform: reattach)
    }

    @ViewBuilder private var top: some View {
        if model.revertWindow == nil { MenuBarHeader() } else { MenuBarRevertStrip() }
    }

    @ViewBuilder private var editor: some View {
        MenuBarWidgetEditor()
        Button { model.isEditingWidgets = false } label: {
            Text(tr("Done")).frame(maxWidth: .infinity)
        }
        .buttonStyle(.borderedProminent)
        .frame(height: MenuBarMetrics.footer)
    }

    @ViewBuilder private var sections: some View {
        MenuBarSectionArea()
        MenuBarFooter(isDetached: isDetached)
    }

    private func reattach() {
        guard !isDetached else { return }
        model.closeDetachedPanel()
    }
}

#Preview("Menu bar panel") { MenuBarPanel().environment(AppModel.preview) }
