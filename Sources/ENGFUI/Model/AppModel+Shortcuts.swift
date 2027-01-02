import Foundation
import ENGFCore

public enum ShortcutAction: Sendable, Hashable {
    case status
    case setLockdown(Bool)
    case setMode(OperatingMode)
    case pause(minutes: Int)
    case resume
    case switchProfile(UUID)
    case setRuleGroup(UUID, Bool)
    case setSeparator(UUID, Bool)
    case setBlocklist(UUID, Bool)
    case setAutomaticProfiles(Bool)
    case setProfileSchedule(UUID, Bool)
}

public enum ShortcutError: Error, Equatable, CustomLocalizedStringResourceConvertible {
    case loweringNotAllowed, settingsLocked, unknownProfile, badDuration, notReady, readingNotAllowed, unknownApplication, unknownItem, hostsNotChanged
    case nothingToSet, badValue, needsInspection, noReportFolder, reportFailed, dataNotRead

    public var localizedStringResource: LocalizedStringResource {
        switch self {
        case .loweringNotAllowed: trResource("Turn on Shortcuts may lower protection in eNGF Settings to run this action.")
        case .settingsLocked: trResource("eNGF settings are locked. Unlock them to run this action.")
        case .unknownProfile: trResource("That profile no longer exists.")
        case .badDuration: trResource("Choose between 1 minute and 24 hours.")
        case .notReady: trResource("eNGF is still starting. Try again.")
        case .readingNotAllowed: trResource("Turn on Shortcuts may read connections in eNGF Settings to run this action.")
        case .unknownApplication: trResource("No recorded application has that name or identifier.")
        case .unknownItem: trResource("That item no longer exists.")
        case .hostsNotChanged: trResource("The hosts file was not changed.")
        case .nothingToSet: trResource("Choose at least one value to set.")
        case .badValue: trResource("That value is not valid.")
        case .needsInspection: trResource("Turn on protocol inspection and detection in eNGF Settings first.")
        case .noReportFolder: trResource("Choose a report folder in eNGF Settings first.")
        case .reportFailed: trResource("The report could not be written.")
        case .dataNotRead: trResource("eNGF could not read its data. The filter keeps the rules it last received.")
        }
    }
}

extension AppModel {
    @discardableResult
    public func runShortcut(_ action: ShortcutAction) throws -> String {
        switch action {
        case .status: break
        case .setLockdown(let on):
            if !on && lockdown { try requireLowering() }
            setLockdown(on)
            if on, !lockdown { throw ShortcutError.dataNotRead }
        case .setMode(let new):
            guard new != mode else { break }
            if !ManagementPolicy.stricter(new, than: mode) { try requireLowering() }
            guard !isSettingsLocked else { throw ShortcutError.settingsLocked }
            setMode(new, by: .user)
        case .pause(let minutes):
            guard (1...1_440).contains(minutes) else { throw ShortcutError.badDuration }
            try requireLowering()
            pauseProtection(for: TimeInterval(minutes * 60))
        case .resume: resumeProtection()
        case .switchProfile(let id):
            guard profiles.contains(where: { $0.id == id }) else { throw ShortcutError.unknownProfile }
            try requireLowering()
            switchProfile(id)
        case .setRuleGroup(let id, let on):
            guard let group = group(id: id) else { throw ShortcutError.unknownItem }
            guard group.isEnabled != on else { break }
            try requireLowering()
            setGroupEnabled(id, on)
        case .setSeparator(let id, let on):
            guard let separator = ruleSeparators.first(where: { $0.id == id }) else { throw ShortcutError.unknownItem }
            guard separator.isActive != on else { break }
            try requireLowering()
            setSeparator(id, active: on)
        case .setBlocklist(let id, let on):
            guard let list = blocklists.first(where: { $0.id == id }) else { throw ShortcutError.unknownItem }
            if !on && list.isEnabled { try requireLowering() }
            if list.isEnabled != on { toggleBlocklist(id) }
        case .setAutomaticProfiles(let on):
            guard settings.switchProfilesAutomatically != on else { break }
            try requireLowering()
            updateSettings(by: .user) { $0.switchProfilesAutomatically = on }
        case .setProfileSchedule(let id, let on):
            guard var profile = profiles.first(where: { $0.id == id }) else { throw ShortcutError.unknownProfile }
            guard profile.scheduleID != nil else { throw ShortcutError.unknownItem }
            guard (profile.isSchedulePaused != true) != on else { break }
            try requireLowering()
            profile.isSchedulePaused = on ? nil : true
            updateProfile(profile)
        }
        if action != .status { auditShortcut("\(action)") }
        let profile = isContentHidden ? [] : [activeProfile.map { tr("Profile: \($0.title)") } ?? tr("Profile: none")]
        return ([status.text, tr("Mode: \(mode.title)"), lockdown ? tr("Lockdown: on") : tr("Lockdown: off")] + profile).joined(separator: "\n")
    }

    func requireReading() throws {
        guard settings.shortcutsMayReadConnections, !isContentHidden else { throw ShortcutError.readingNotAllowed }
    }

    func requireUnlocked() throws {
        guard !isSettingsLocked else { throw ShortcutError.settingsLocked }
    }

    func requireLowering() throws {
        guard settings.shortcutsMayLowerProtection else { throw ShortcutError.loweringNotAllowed }
        guard !isSettingsLocked else { throw ShortcutError.settingsLocked }
    }
}
