import AppKit
import ENGFCore
import OSLog

final class ControlQuestionAlert: NSObject {
    static let armingSeconds: TimeInterval = 2
    private static let tick: TimeInterval = 0.25
    private static let shownPrograms = 3
    static let level = NSWindow.Level(rawValue: NSWindow.Level.modalPanel.rawValue - 1)

    private let alert: NSAlert
    private let mayAct: (_ isByHand: Bool) -> Bool
    private let press = ControlPress()
    private var monitor: Any?
    private var focus: NSKeyValueObservation?
    private static let log = Logger(subsystem: "io.github.usenetj23.engf.app", category: "control-question")
    private let currentEvent: () -> ControlPress.Event?
    private let ending: () -> ControlAnswer?
    private var answer: ((ControlAnswer) -> Void)?
    private var timer: Timer?
    private let uptime: () -> TimeInterval
    private let isInSight: () -> Bool
    private let isInFront: () -> Bool
    private let hint = NSTextField(labelWithString: tr("To continue, first click this window."))
    private var seenSince: TimeInterval?
    private var place: Place?

    init(_ alert: NSAlert, mayAct: @escaping (_ isByHand: Bool) -> Bool, ending: @escaping () -> ControlAnswer?,
         uptime: @escaping () -> TimeInterval = { ProcessInfo.processInfo.systemUptime }, isInSight: (() -> Bool)? = nil,
         isInFront: (() -> Bool)? = nil, currentEvent: (() -> ControlPress.Event?)? = nil, answer: @escaping (ControlAnswer) -> Void) {
        self.alert = alert; self.mayAct = mayAct; self.ending = ending; self.uptime = uptime; self.answer = answer
        let window = alert.window, button = alert.buttons[1]
        self.currentEvent = currentEvent ?? { NSApp?.currentEvent.map { ControlPress.Event($0, on: button) } }
        self.isInSight = isInSight ?? { Self.isInSight(window) }
        self.isInFront = isInFront ?? { NSApp?.isActive == true && window.isKeyWindow }
        super.init()
        alert.accessoryView = Self.stacked(alert.accessoryView, hint)
        hint.isHidden = true
        let refuse = alert.buttons[0], allow = alert.buttons[1]
        refuse.keyEquivalent = "\r"
        refuse.target = self
        refuse.action = #selector(pressedNo)
        allow.keyEquivalent = ""
        allow.isEnabled = false
        allow.target = self
        allow.action = #selector(pressedYes)
        alert.window.initialFirstResponder = refuse
        alert.window.identifier = InputGuard.guardedAlert
        focus = window.observe(\.firstResponder) { [weak self] _, _ in MainActor.assumeIsolated { self?.focusMoved() } }
    }

    static func ask(_ question: ControlQuestion, caller: [String], mayAct: @escaping @MainActor (Bool) -> Bool,
                    ending: @escaping @MainActor () -> ControlAnswer?) async -> ControlAnswer {
        await present(make(question, caller: caller), mayAct: mayAct, ending: ending)
    }

    static func present(_ alert: NSAlert, mayAct: @escaping @MainActor (Bool) -> Bool, ending: @escaping @MainActor () -> ControlAnswer?) async -> ControlAnswer {
        if let ended = ending() { return ended }
        return await withCheckedContinuation { continuation in
            ControlQuestionAlert(alert, mayAct: mayAct, ending: ending) { continuation.resume(returning: $0) }.show()
        }
    }

    private func show() {
        alert.layout()
        let window = alert.window
        window.level = Self.level
        window.hidesOnDeactivate = false
        window.canHide = false
        window.collectionBehavior.insert(.moveToActiveSpace)
        window.center()
        NSApp.activate()
        window.makeKeyAndOrderFront(nil)
        window.orderFrontRegardless()
        let timer = Timer(timeInterval: Self.tick, repeats: true) { [self] _ in MainActor.assumeIsolated { look() } }
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
        monitor = NSEvent.addLocalMonitorForEvents(matching: [.leftMouseDown, .keyDown]) { [weak self] event in
            if let self { note(ControlPress.Event(event, on: alert.buttons[1])) }
            return event
        }
        watch()
    }

    func watch() {
        let window = alert.window, center = NotificationCenter.default
        center.addObserver(self, selector: #selector(startAgain), name: NSWindow.didResignKeyNotification, object: window)
        for change in [NSWindow.didChangeOcclusionStateNotification, NSWindow.didMoveNotification, NSWindow.didResizeNotification] {
            center.addObserver(self, selector: #selector(windowChanged), name: change, object: nil)
        }
        center.addObserver(self, selector: #selector(startAgain), name: NSApplication.didResignActiveNotification, object: nil)
        NSWorkspace.shared.notificationCenter.addObserver(self, selector: #selector(startAgain), name: NSWorkspace.activeSpaceDidChangeNotification, object: nil)
    }

    func unwatch() {
        // swiftlint:disable:next notification_center_detachment
        NotificationCenter.default.removeObserver(self)
        NSWorkspace.shared.notificationCenter.removeObserver(self)
    }

    func look() {
        let place = Place(alert)
        if self.place?.isSame(as: place) != true { (self.place, seenSince) = (place, nil) }
        seenSince = isInSight() ? seenSince ?? uptime() : nil
        alert.buttons[1].isEnabled = isArmed
        hint.isHidden = isInFront()
        if let ended = ending() { finish(ended) }
    }

    @objc private func windowChanged(_ note: Notification) {
        guard let changed = note.object as? NSWindow, changed === alert.window || changed.parent === alert.window else { return }
        if note.name != NSWindow.didChangeOcclusionStateNotification, place?.isSame(as: Place(alert)) == true { return }
        startAgain()
    }

    private struct Place {
        private static let tolerance: CGFloat = 1
        private let window: NSRect, button: NSRect, middle: NSPoint

        init(_ alert: NSAlert) {
            let allow = alert.buttons[1], drawn = ControlQuestionAlert.drawnWindow(of: alert.window).frame
            window = alert.window.frame
            button = allow.window.map { $0.convertToScreen(allow.convert(allow.bounds, to: nil)) } ?? .zero
            middle = NSPoint(x: drawn.midX, y: drawn.midY)
        }

        func isSame(as other: Place) -> Bool {
            let moves = [window.minX - other.window.minX, window.minY - other.window.minY, window.maxX - other.window.maxX, window.maxY - other.window.maxY,
                         button.minX - other.button.minX, button.minY - other.button.minY, button.maxX - other.button.maxX, button.maxY - other.button.maxY,
                         middle.x - other.middle.x, middle.y - other.middle.y]
            return moves.allSatisfy { abs($0) < Self.tolerance }
        }
    }

    @objc func startAgain() {
        seenSince = nil
        alert.buttons[1].isEnabled = false
    }

    func note(_ event: ControlPress.Event) { press.note(event) }

    private func focusMoved() {
        note(ControlPress.Event(kind: .focus, time: uptime(), isHardware: false, isOnButton: alert.window.firstResponder === alert.buttons[1]))
    }

    private var isArmed: Bool { seenSince.map { uptime() - $0 >= Self.armingSeconds } ?? false }

    private static func isInSight(_ window: NSWindow) -> Bool {
        guard NSApp?.isActive == true, window.isKeyWindow, window.isVisible, window.isOnActiveSpace,
              window.screen?.frame.contains(window.frame) == true else { return false }
        return isShownWhole(window)
    }

    static func isShownWhole(_ window: NSWindow) -> Bool {
        let drawn = drawnWindow(of: window)
        guard drawn.occlusionState.contains(.visible) else { return false }
        let stack = StackedWindow.all()
        guard let listed = stack.first(where: { $0.number == drawn.windowNumber }) else { return false }
        return !StackedWindow.isPartlyCovered(listed.number, part: listed.part(window.frame, of: drawn.frame),
                                              isOnOneScreen: window.screen?.frame.contains(drawn.frame) == true, in: stack)
    }

    static func drawnWindow(of window: NSWindow) -> NSWindow {
        if window.occlusionState.contains(.visible) { return window }
        return window.childWindows?.first { $0.isVisible && $0.frame.contains(window.frame) } ?? window
    }

    @objc private func pressedNo() { finish(.refused) }

    @objc private func pressedYes() {
        guard isInSight(), isArmed, let seenSince, place?.isSame(as: Place(alert)) == true else {
            Self.log.notice("Allow pressed while the question was not in sight for long enough")
            return startAgain()
        }
        let verdict = press.judge(currentEvent(), armedAt: seenSince + Self.armingSeconds)
        if verdict != .byHand {
            let event = NSApp?.currentEvent
            Self.log.notice("Allow not by hand: \(String(describing: verdict), privacy: .public), event \(event?.type.rawValue ?? 0), source \(event?.source ?? -1), own \(getpid())")
        }
        finish(ending() ?? (mayAct(verdict == .byHand) ? .approved : .notByHand))
    }

    private func finish(_ result: ControlAnswer) {
        guard let answer else { return }
        self.answer = nil
        timer?.invalidate()
        timer = nil
        monitor.map(NSEvent.removeMonitor)
        monitor = nil
        focus = nil
        unwatch()
        alert.window.orderOut(nil)
        answer(result)
    }

    static func make(_ question: ControlQuestion, caller: [String], own: String? = Bundle.main.executablePath) -> NSAlert {
        let alert = NSAlert()
        alert.alertStyle = .warning
        alert.messageText = question.origin == .aiApp ? tr("Let an AI app change eNGF (MCP)?") : tr("Let engfctl loosen protection?")
        let names = caller.prefix(shownPrograms).map { ControlApproval.line($0 == own ? "engfctl" : LogEntry.programName($0), limit: 40, marksHidden: true) }
        let from = names.isEmpty ? tr("The calling program is not known.")
            : tr("Called from, nearest first: \(names.joined(separator: ", ")). A program can pose as another one.")
        alert.informativeText = question.change + "\n\n" + from
        if !question.details.isEmpty { alert.accessoryView = list(question.details) }
        alert.addButton(withTitle: tr("Don’t Allow"))
        alert.addButton(withTitle: tr("Allow"))
        return alert
    }

    private static func stacked(_ list: NSView?, _ hint: NSTextField) -> NSView {
        hint.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        hint.textColor = .secondaryLabelColor
        let size = hint.fittingSize, top = list.map { $0.frame.height + 4 } ?? 0
        let view = NSView(frame: NSRect(x: 0, y: 0, width: max(size.width, list?.frame.width ?? 0), height: size.height + top))
        hint.frame = NSRect(x: 0, y: 0, width: view.frame.width, height: size.height)
        if let list {
            list.setFrameOrigin(NSPoint(x: 0, y: size.height + 4))
            view.addSubview(list)
        }
        view.addSubview(hint)
        return view
    }


    static let shownRows = 17
    private static let rowHeight: CGFloat = 14
    private static let listWidth: CGFloat = 520

    static func rows(of lines: [String]) -> Int { Int((list(lines).frame.height / rowHeight).rounded(.up)) }

    static func list(_ lines: [String]) -> NSTextField {
        let style = NSMutableParagraphStyle()
        style.headIndent = 16
        style.baseWritingDirection = .leftToRight
        (style.minimumLineHeight, style.maximumLineHeight) = (rowHeight, rowHeight)
        let field = NSTextField(wrappingLabelWithString: "")
        field.isSelectable = false
        field.attributedStringValue = NSAttributedString(string: lines.joined(separator: "\n"), attributes: [
            .font: NSFont.systemFont(ofSize: NSFont.smallSystemFontSize), .foregroundColor: NSColor.labelColor, .paragraphStyle: style,
        ])
        let bounds = NSRect(x: 0, y: 0, width: listWidth, height: .greatestFiniteMagnitude)
        field.frame = NSRect(x: 0, y: 0, width: listWidth, height: field.cell?.cellSize(forBounds: bounds).height ?? 0)
        return field
    }
}
