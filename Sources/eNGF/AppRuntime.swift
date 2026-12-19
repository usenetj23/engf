import AppKit
import os
import ENGFUI
import ENGFCore

final class AppRuntime {
    static let shared = AppRuntime()

    let model: AppModel
    let hotKey: GlobalHotKey
    private let launches: [() -> Void]

    private init() {
        let model = Composition.make()
        let alerts = AlertPanelController(model: model)
        let errors = ErrorPresenter(model: model)
        let dock = DockIconController(model: model)
        hotKey = GlobalHotKey(model: model)
        launches = [alerts.start, errors.start, dock.start, hotKey.start]
        self.model = model
    }

    func start() {
        launches.forEach { $0() }
        model.watchAudience()
        Task { await model.start() }
    }
}

final class AppDelegate: NSObject, NSApplicationDelegate {
    func applicationDidFinishLaunching(_ notification: Notification) { AppRuntime.shared.start() }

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
