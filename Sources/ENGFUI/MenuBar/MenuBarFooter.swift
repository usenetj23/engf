import SwiftUI
import ENGFCore

struct MenuBarFooter: View {
    @Environment(AppModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    var isDetached = false

    var body: some View {
        HStack(spacing: Theme.Spacing.row) {
            appName
            Spacer(minLength: 0)
            iconButton("Edit widgets", "square.grid.2x2") { model.isEditingWidgets = true }
                .disabled(model.isSettingsLocked)
            ForEach([Route.networkMonitor, .rules], id: \.self) { route in
                iconButton(route.title, route.symbolName) { model.navigate(to: route) }
            }
            if !isDetached {
                iconButton("Detach this panel into a window that stays on top", "pip.exit", action: detach)
            }
            pauseControl
            lockdownButton
            appMenu
        }
        .buttonStyle(.borderless)
        .menuStyle(.button)
        .menuIndicator(.hidden)
        .padding(.horizontal, Theme.Spacing.xs)
        .frame(height: MenuBarMetrics.footer)
    }


    @ViewBuilder private var appName: some View {
        let name = Text("eNGF").font(.callout.weight(.semibold)).foregroundStyle(.secondary)
        if isDetached {
            name
        } else {
            name.contentShape(Rectangle())
                .gesture(DragGesture(minimumDistance: 20).onEnded { _ in detach() })
                .help("Drag to detach this panel into a window that stays on top")
        }
    }

    private func detach() {
        model.openWindow(id: AppModel.detachedPanelWindowID)
        dismiss()
    }


    private func glyph(_ symbol: String, color: Color = .secondary) -> some View {
        Image(systemName: symbol)
            .font(.system(size: 15))
            .foregroundStyle(color)
            .frame(width: 28, height: 26)
    }

    private func iconButton(_ title: String, _ symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) { glyph(symbol) }
            .help(title)
            .accessibilityLabel(title)
    }

    @ViewBuilder private var pauseControl: some View {
        if model.pause == nil {
            Menu { PauseMenuItems() } label: { glyph("pause") }
                .fixedSize()
                .disabled(!model.canPauseProtection || model.isSettingsLocked)
                .help(model.canPauseProtection ? "Allow every connection for a while" : "Turn the network filter on to pause it")
                .accessibilityLabel("Pause protection")
        } else {
            Button { model.resumeProtection() } label: { glyph("play.fill", color: Theme.attention) }
                .help("Resume protection now")
                .accessibilityLabel("Resume protection")
        }
    }

    private var lockdownButton: some View {
        let isOn = model.lockdown
        return Button { model.setLockdown(!isOn, by: .user) } label: {
            glyph(isOn ? "lock.fill" : "lock.open", color: isOn ? Theme.denied : .secondary)
        }
        .disabled(model.isSettingsLocked && isOn)
        .help(isOn ? "Lift lockdown: only Allow rules pass right now"
                   : "Lockdown: cut every connection except Allow rules and the local network")
        .accessibilityLabel(isOn ? "Lift lockdown" : "Start lockdown")
    }

    private var appMenu: some View {
        let title = "Settings, report a problem and quit"
        return Menu {
            Button("Settings…", action: model.openSettingsWindow).keyboardShortcut(",", modifiers: .command)
            ReportProblemMenu(model: model)
            Divider()
            Button("Quit eNGF", action: model.quit).keyboardShortcut("q", modifiers: .command)
        } label: {
            glyph("gearshape")
        }
        .fixedSize()
        .help(title)
        .accessibilityLabel(title)
    }
}
