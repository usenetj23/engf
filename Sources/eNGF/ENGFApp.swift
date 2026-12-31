import SwiftUI
import ENGFUI

struct ENGFApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @Environment(\.openWindow) private var openWindow
    @State private var model = AppRuntime.shared.model

    var body: some Scene {
        Window("eNGF", id: AppModel.mainWindowID) {
            RootView()
                .builtWhileWindowOpen()
                .environment(model)
                .onAppear { model.installWindowOpener(openWindow) }
                .onChange(of: model.settings.windowStaysOnTop, initial: true) { model.applyKeepOnTop() }
                .handlesExternalEvents(preferring: ["engf"], allowing: ["*"])
        }
        .defaultSize(width: 1280, height: 800)
        .windowLevel(model.settings.windowStaysOnTop ? .floating : .normal)
        .windowToolbarStyle(.unified)
        .commands { ENGFCommands(model: model); WindowCommands(model: model); MapCommands() }

        window("Rule", id: AppModel.ruleEditorWindowID, width: 820, height: 700) { RuleEditorWindow() }
            .windowLevel(.floating)
            .windowResizability(.contentMinSize)
            .defaultPosition(.center)
            .restorationBehavior(.disabled)
            .commandsRemoved()

        window("What Was Blocked", id: AppModel.whatWasBlockedWindowID, width: 600, height: 580) { WhatWasBlockedView() }
        window("Tidy Up", id: AppModel.tidyUpWindowID, width: 1040, height: 760) { TidyUpView() }
        window("Packet Captures", id: AppModel.capturesWindowID, width: 1320, height: 860) { CapturesView() }
            .keyboardShortcut("p", modifiers: [.command, .shift])
        window("Logs", id: AppModel.logWindowID, width: 1240, height: 760) { LogsView() }
            .keyboardShortcut("l", modifiers: [.command, .shift])
        window("LAN Devices", id: AppModel.lanDevicesWindowID, width: 1320, height: 700) { LanDevicesView() }
        window("Statistics", id: AppModel.statisticsWindowID, width: 920, height: 720) { StatisticsView() }

        Window("Network Tools", id: AppModel.networkToolsWindowID) {
            NetworkToolsView().builtWhileWindowOpen().environment(model)
                .frame(minWidth: 860, minHeight: 600)
        }
        .defaultSize(width: 920, height: 720)

        Window("eNGF Panel", id: AppModel.detachedPanelWindowID) {
            DetachedPanelContent().environment(model)
        }
        .windowLevel(.floating)
        .windowResizability(.contentSize)
        .defaultPosition(.topTrailing)
        .commandsRemoved()

        MenuBarExtra(isInserted: menuBarIconShown) {
            MenuBarContent().environment(model)
        } label: {
            MenuBarLabel(model: model).environment(model)
        }
        .menuBarExtraStyle(.window)

        Settings { SettingsContent().environment(model) }
            .defaultSize(width: 640, height: 640)
            .windowResizability(.contentMinSize)
    }

    private func window(_ title: LocalizedStringKey, id: String, width: CGFloat, height: CGFloat,
                        @ViewBuilder content: () -> some View) -> some Scene {
        Window(title, id: id) { content().builtWhileWindowOpen().environment(model) }
            .defaultSize(width: width, height: height)
    }

    private var menuBarIconShown: Binding<Bool> {
        Binding {
            model.settings.showMenuBarIcon
        } set: { shown in
            guard shown != model.settings.showMenuBarIcon else { return }
            model.updateSettings { $0.showMenuBarIcon = shown }
        }
    }
}
