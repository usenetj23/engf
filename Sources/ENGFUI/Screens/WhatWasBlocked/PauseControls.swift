import SwiftUI
import ENGFCore


extension AppModel {
    var canPauseProtection: Bool { filterEnabled && status.isFiltering }
}

struct PauseMenuItems: View {
    private static var choices: [(title: String, length: TimeInterval?)] { [(tr("15 Minutes"), 900), (tr("1 Hour"), 3600), (tr("Until Restart"), nil)] }

    @Environment(AppModel.self) private var model
    var origin: ChangeOrigin = .user

    var body: some View {
        ForEach(Self.choices, id: \.title) { choice in
            Button(choice.title) { model.pauseProtection(for: choice.length, by: origin) }
        }
    }
}

struct PauseControl: View {
    @Environment(AppModel.self) private var model
    var origin: ChangeOrigin = .user

    var body: some View {
        if model.pause == nil {
            let canPause = model.canPauseProtection
            Menu(tr("Pause")) { PauseMenuItems(origin: origin) }
                .fixedSize()
                .disabled(model.isSettingsLocked || !canPause)
                .help(canPause ? tr("Allow every connection for a while") : tr("Turn the network filter on to pause it"))
        } else {
            Button(tr("Resume")) { model.resumeProtection() }
                .help(tr("Resume protection now"))
        }
    }
}

struct PauseTimeLeft: View {
    let pause: FilterPause

    var body: some View {
        if let end = pause.until {
            TimelineView(PauseCountdownSchedule(until: end)) { context in
                Text(Self.text(remaining: end.timeIntervalSince(context.date)))
                    .tabularNumbers()
            }
            .id(end)
        } else {
            Text(tr("Until restart"))
        }
    }

    static func text(remaining: TimeInterval) -> String {
        if remaining <= 0 { return tr("Resuming") }
        if remaining <= 60 { return tr("\(Int(remaining.rounded(.up))) s left") }
        let (hours, minutes) = Int((remaining / 60).rounded(.up)).quotientAndRemainder(dividingBy: 60)
        switch (hours, minutes) {
        case (0, _): return tr("\(minutes) min left")
        case (_, 0): return tr("\(hours) h left")
        default: return tr("\(hours) h \(minutes) min left")
        }
    }
}

struct PauseCountdownSchedule: TimelineSchedule {
    let until: Date

    func entries(from start: Date, mode: Mode) -> some Sequence<Date> {
        let end = until
        return sequence(first: start) { date in
            let left = end.timeIntervalSince(date)
            guard left > 0 else { return nil }
            return date + (left > 60 ? min(60, left - 60) : min(1, left))
        }
    }
}
