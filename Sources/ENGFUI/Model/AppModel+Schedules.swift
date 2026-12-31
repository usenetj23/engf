import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    public func addSchedule(name: String) -> Schedule {
        let schedule = Schedule(name: name, weekdays: [2, 3, 4, 5, 6], windows: [.init(start: 8 * 60, end: 20 * 60)])
        changeSetup([.add(schedule, LiveSetup.Uses(rules: 0))], by: .user)
        return schedule
    }

    public func updateSchedule(_ schedule: Schedule) {
        guard changeSetup([.change(schedule)], by: .user) else { return }
        applySchedules(at: Date())
    }

    @discardableResult
    public func deleteSchedule(_ id: UUID) -> Bool {
        changeSetup([.delete(.schedules, id, namings(ofSchedule: id))], by: .user) {
            for var profile in profiles where profile.scheduleID == id {
                profile.scheduleID = nil
                updateProfile(profile, by: .app)
            }
        }
    }

    func namings(ofSchedule id: UUID) -> LiveSetup.Uses {
        LiveSetup.Uses(rules: rules.count { $0.scheduleID == id } + ruleSeparators.count { $0.scheduleID == id }, profiles: profiles.count { $0.scheduleID == id })
    }

    public func scheduleUses(_ id: UUID) -> [String] {
        let count = rules.count { $0.scheduleID == id }
        return (count > 0 ? [tr("\(count) rules")] : [])
            + ruleSeparators.filter { $0.scheduleID == id }.map { tr("Separator “\($0.name)”") }
            + appGroups.filter { $0.scheduleID == id }.map { tr("Application group “\($0.name)”") }
    }

    public func scheduleName(_ id: UUID) -> String {
        schedules.first { $0.id == id }?.name ?? tr("Missing schedule")
    }

    func scheduleNames(of rule: Rule) -> [String] {
        let group: UUID? = if case .group(let id) = rule.condition.app { appGroups.first { $0.id == id }?.scheduleID } else { nil }
        let ids = [rule.scheduleID, ruleSeparators.holder(for: rule)?.scheduleID, group].compactMap(\.self)
        return ids.reduce(into: [UUID]()) { if !$0.contains($1) { $0.append($1) } }.map(scheduleName)
    }

    func lifetimeText(of rule: Rule) -> String {
        var names = scheduleNames(of: rule)
        if let action = rule.scheduledAction, let id = rule.scheduleID {
            let name = scheduleName(id)
            names[0] = switch action {
            case .allow: tr("Allow during \(name)")
            case .deny: tr("Deny during \(name)")
            case .ask: tr("Ask during \(name)")
            case .pass: tr("Continue during \(name)")
            }
        }
        return ([rule.lifetime.title] + names).joined(separator: ", ")
    }

    func noteOpenSchedules(at date: Date) {
        let open = Set(schedules.filter { $0.isActive(at: date) }.map(\.id))
        guard open != openSchedules else { return }
        openSchedules = open
        scheduleVerdictReevaluation()
    }

    public func profiles(usingSchedule id: UUID) -> [Profile] { profiles.filter { $0.scheduleID == id } }

    func scheduledProfile(at date: Date) -> Profile? {
        profiles.filter { isHere($0.machineID) }.sorted { $0.sortOrder < $1.sortOrder }.first { profile in
            profile.isSchedulePaused != true && profile.scheduleID.flatMap { id in schedules.first { $0.id == id } }?.isActive(at: date) == true
        }
    }

    func dataLimitProfile(at date: Date) -> Profile? {
        let limited = profiles.filter { isHere($0.machineID) && $0.dailyDataLimit != nil }
        guard !limited.isEmpty else { return nil }
        return ProfileSwitcher.overDataLimit(limited, used: DataLimits.usedByAll(in: ledger, now: date))
    }

    func applySchedules(at date: Date) {
        guard settings.switchProfilesAutomatically else { return }
        let limited = dataLimitProfile(at: date), ended = limited == nil ? dataLimitProfileID : nil
        dataLimitProfileID = limited?.id
        let due = limited ?? scheduledProfile(at: date)
        guard due?.id != scheduledProfileID else { return }
        scheduledProfileID = due?.id
        if due == nil, let ended, ended != profileApartFromCall { return }
        let target = due ?? ProfileSwitcher.select(from: profiles.filter(appliesHere), for: network, networks: profileNetworks)
        if let target, ended != nil, let call = callProfileUsed, call == activeProfileID, profileBeforeCall != nil {
            rememberCall(before: target.id, call: call)
        } else if let target, target.id != activeProfileID {
            switchProfile(target.id)
            noticeProfileSwitch(to: target)
        }
    }
}
