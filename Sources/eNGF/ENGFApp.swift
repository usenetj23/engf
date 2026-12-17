import SwiftUI
import AppKit
import os
import ENGFUI
import ENGFCore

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
                .handlesExternalEvents(preferring: ["engf"], allowing: ["*"])
        }
        .defaultSize(width: 1280, height: 800)
        .windowLevel(model.settings.windowStaysOnTop ? .floating : .normal)
        .windowToolbarStyle(.unified)
        .commands { ENGFCommands(model: model); WindowCommands(model: model); MapCommands() }

        Window("Rule", id: AppModel.ruleEditorWindowID) {
            RuleEditorWindow().builtWhileWindowOpen().environment(model)
        }
        .windowLevel(.floating)
        .windowResizability(.contentMinSize)
        .defaultSize(width: 820, height: 700)
        .defaultPosition(.center)
        .restorationBehavior(.disabled)
        .commandsRemoved()

        Window("What Was Blocked", id: AppModel.whatWasBlockedWindowID) {
            WhatWasBlockedView().builtWhileWindowOpen().environment(model)
        }
        .defaultSize(width: 600, height: 580)

        Window("Tidy Up", id: AppModel.tidyUpWindowID) {
            TidyUpView().builtWhileWindowOpen().environment(model)
        }
        .defaultSize(width: 1040, height: 760)

        Window("Packet Captures", id: AppModel.capturesWindowID) {
            CapturesView().builtWhileWindowOpen().environment(model)
        }
        .defaultSize(width: 1320, height: 860)
        .keyboardShortcut("p", modifiers: [.command, .shift])

        Window("Logs", id: AppModel.logWindowID) {
            LogsView().builtWhileWindowOpen().environment(model)
        }
        .defaultSize(width: 1240, height: 760)
        .keyboardShortcut("l", modifiers: [.command, .shift])

        Window("LAN Devices", id: AppModel.lanDevicesWindowID) {
            LanDevicesView().builtWhileWindowOpen().environment(model)
        }
        .defaultSize(width: 1320, height: 700)

        Window("Statistics", id: AppModel.statisticsWindowID) {
            StatisticsView().builtWhileWindowOpen().environment(model)
        }
        .defaultSize(width: 920, height: 720)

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

        MenuBarExtra(isInserted: Binding(get: { model.settings.showMenuBarIcon }, set: { v in if v != model.settings.showMenuBarIcon { model.updateSettings { $0.showMenuBarIcon = v } } })) {
            MenuBarContent().environment(model)
        } label: {
            MenuBarLabel(model: model).environment(model)
        }
        .menuBarExtraStyle(.window)

        Settings {
            SettingsContent().environment(model)
        }
        .defaultSize(width: 640, height: 640)
        .windowResizability(.contentMinSize)
    }
}

@MainActor
final class AppRuntime {
    static let shared = AppRuntime()

    let model: AppModel
    let alerts: AlertPanelController
    let errors: ErrorPresenter
    let dockIcon: DockIconController
    let hotKey: GlobalHotKey

    private init() {
        model = Composition.make().model
        alerts = AlertPanelController(model: model)
        errors = ErrorPresenter(model: model)
        dockIcon = DockIconController(model: model)
        hotKey = GlobalHotKey(model: model)
    }

    func start() {
        alerts.start()
        errors.start()
        dockIcon.start()
        hotKey.start()
        model.watchAudience()
        Task { await model.start() }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) {
        AppRuntime.shared.start()
    }

    func application(_ application: NSApplication, open urls: [URL]) {
        for url in urls { AppRuntime.shared.model.handleWidgetURL(url) }
    }

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }

    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        if !flag { AppRuntime.shared.model.windowOpener?() }
        return true
    }

    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        AppRuntime.shared.hotKey.stop()
        let sessionEnding = Self.quitIsForSessionEnd()
        let limit = sessionEnding ? 10 : 30
        let replied = OSAllocatedUnfairLock(initialState: false)
        let reply: @Sendable () -> Void = {
            guard replied.withLock({ done in defer { done = true }; return !done }) else { return }
            DispatchQueue.main.async { NSApp.reply(toApplicationShouldTerminate: true) }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(limit), execute: reply)
        Task {
            let model = AppRuntime.shared.model
            if sessionEnding { await model.sessionWillEnd() }
            await model.stop()
            reply()
        }
        return .terminateLater
    }

    private static func quitIsForSessionEnd() -> Bool {
        guard let event = NSAppleEventManager.shared().currentAppleEvent else { return false }
        let key = AEKeyword(kAEQuitReason)
        guard let reason = (event.attributeDescriptor(forKeyword: key) ?? event.paramDescriptor(forKeyword: key))?.typeCodeValue
        else { return false }
        return [kAELogOut, kAEReallyLogOut, kAERestart, kAEShutDown].map { OSType($0) }.contains(reason)
    }
}

struct ENGFCommands: Commands {
    let model: AppModel
    @Environment(\.openWindow) private var openWindow

    var body: some Commands {
        CommandGroup(after: .appInfo) {
            if let updater = model.softwareUpdater { CheckForUpdatesButton(updater: updater) }
        }
        CommandGroup(replacing: .appTermination) {
            if model.uninstaller != nil {
                Button("Uninstall eNGF…") { model.uninstall() }
                Divider()
            }
            Button("Quit eNGF") { model.quit() }.keyboardShortcut("q", modifiers: .command)
        }
        CommandGroup(replacing: .newItem) {
            Button("New Rule…") { model.presentNewRuleEditor() }.keyboardShortcut("n", modifiers: .command)
        }
        CommandGroup(after: .textEditing) {
            Button("Find") { model.searchFocusToken += 1 }.keyboardShortcut("f", modifiers: .command)
        }
        CommandGroup(after: .help) {
            Button("Focus eNGF") {
                NSApp.activate(ignoringOtherApps: true)
                model.windowOpener?()
            }
            .keyboardShortcut("n", modifiers: [.command, .control, .option])
            Button("What Was Blocked…") {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: AppModel.whatWasBlockedWindowID)
            }
            Button("Statistics") {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: AppModel.statisticsWindowID)
            }
            Button("Network Tools") {
                NSApp.activate(ignoringOtherApps: true)
                openWindow(id: AppModel.networkToolsWindowID)
            }
            Button("Show Waiting Alerts") { model.showPendingAlerts() }
                .disabled(model.pendingAlerts.isEmpty)
            Divider()
            ReportProblemMenu(model: model)
        }
        CommandMenu("Go") {
            ForEach(Route.allCases.filter { $0.shortcutKey != nil }) { route in
                Button(route.title) { model.navigate(to: route) }.keyboardShortcut(route.shortcutKey!, modifiers: .command)
            }
        }
    }
}
