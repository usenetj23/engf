import Foundation
import ENGFCore

extension AppModel {
    @discardableResult
    public func addSchedule(name: String) -> Schedule {
        let schedule = Schedule(name: name, weekdays: [2, 3, 4, 5, 6], windows: [.init(start: 8 * 60, end: 20 * 60)])
        schedules.append(schedule)
        persistSchedules()
        return schedule
    }

    public func updateSchedule(_ schedule: Schedule) {
        guard let i = schedules.firstIndex(where: { $0.id == schedule.id }), schedules[i] != schedule else { return }
        var renamedOnly = schedule
        renamedOnly.name = schedules[i].name
        guard renamedOnly == schedules[i] || permitsChange(by: .user) else { return }
        schedules[i] = schedule
        persistSchedules()
        pushConfiguration()
        applySchedules(at: Date())
    }

    @discardableResult
    public func deleteSchedule(_ id: UUID) -> Bool {
        guard scheduleUses(id).isEmpty else { return false }
        guard !profiles.contains(where: { $0.scheduleID == id }) || permitsChange(by: .user) else { return false }
        for var profile in profiles where profile.scheduleID == id {
            profile.scheduleID = nil
            updateProfile(profile, by: .app)
        }
        schedules.removeAll { $0.id == id }
        persistSchedules()
        pushConfiguration()
        return true
    }

    public func scheduleUses(_ id: UUID) -> [String] {
        let count = rules.count { $0.scheduleID == id }
        return (count > 0 ? ["\(count) \(count == 1 ? "rule" : "rules")"] : [])
            + ruleSeparators.filter { $0.scheduleID == id }.map { "Separator “\($0.name)”" }
            + appGroups.filter { $0.scheduleID == id }.map { "Application group “\($0.name)”" }
    }

    public func scheduleName(_ id: UUID) -> String {
        schedules.first { $0.id == id }?.name ?? "Missing schedule"
    }

    func scheduleNames(of rule: Rule) -> [String] {
        let group: UUID? = if case .group(let id) = rule.condition.app { appGroups.first { $0.id == id }?.scheduleID } else { nil }
        let ids = [rule.scheduleID, ruleSeparators.holder(for: rule)?.scheduleID, group].compactMap(\.self)
        return ids.reduce(into: [UUID]()) { if !$0.contains($1) { $0.append($1) } }.map(scheduleName)
    }

    func lifetimeText(of rule: Rule) -> String {
        var names = scheduleNames(of: rule)
        if let action = rule.scheduledAction, let id = rule.scheduleID {
            names[0] = "\(action.title) during \(scheduleName(id))"
        }
        return ([rule.lifetime.title] + names).joined(separator: ", ")
    }

    func addMissingSchedules(_ incoming: [Schedule]) {
        let missing = incoming.filter { schedule in !schedules.contains { $0.id == schedule.id } }
        guard !missing.isEmpty else { return }
        schedules += missing
        persistSchedules()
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
        let target = due ?? ProfileSwitcher.select(from: profiles.filter { isHere($0.machineID) }, for: network, networks: profileNetworks)
        if let target, ended != nil, let call = callProfileUsed, call == activeProfileID, profileBeforeCall != nil {
            rememberCall(before: target.id, call: call)
        } else if let target, target.id != activeProfileID {
            switchProfile(target.id)
            noticeProfileSwitch(to: target)
        }
    }

    func persistSchedules() {
        guard let data = try? JSONEncoder().encode(schedules) else { return }
        persist(.setting(StoreKey.schedules, String(decoding: data, as: UTF8.self)))
    }
}
