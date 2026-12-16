import Foundation
import ENGFCore

extension AppModel {
    func previewImpact(of rule: Rule, profileChanges: [UUID: Bool] = [:]) async -> ImpactPreview {
        var edited = rules
        if let i = index(ofRule: rule.id) { edited[i] = rule } else { edited.append(rule) }
        var new = engineConfiguration
        new.rules = enforced(edited)
        if var profile = new.profile, let isOn = profileChanges[profile.id] {
            if isOn { profile.enabledGroupIDs.insert(rule.groupID) } else { profile.enabledGroupIDs.remove(rule.groupID) }
            new.profile = profile
        }
        return await previewImpact(to: new)
    }

    func previewImpact(ofSwitchingTo profile: Profile) async -> ImpactPreview {
        var new = engineConfiguration
        new.profile = profile
        new.mode = settings.learningUntil != nil && profile.mode == .alert ? .silentAllow : profile.mode
        return await previewImpact(to: new)
    }

    var impactPreviewNote: String? {
        if !status.isFiltering { return "The filter is not running: shown as the rules would decide." }
        if !filterEnabled { return "Protection is off: shown as the rules would decide." }
        if pause != nil { return "Protection is paused: shown as the rules decide once it resumes." }
        if monitorOnly { return "Monitoring Only is on: nothing is blocked until it is off." }
        return nil
    }

    private func previewImpact(to new: RuleEngine.Configuration) async -> ImpactPreview {
        let vpnCarriesTraffic = !isNoVPNProfileInForce
        let before = ImpactPreview.deciding(engineConfiguration.inForce(vpnCarriesTraffic: vpnCarriesTraffic))
        let after = ImpactPreview.deciding(new.inForce(vpnCarriesTraffic: vpnCarriesTraffic))
        let now = clock()
        let records = Array(flows.values)
        let cached = evaluator as? CachedRuleEvaluator
        return await Task.detached(priority: .userInitiated) {
            let recent = ImpactPreview.recent(records, now: now)
            let open = records.filter(\.isLive).map {
                ConnectionRequest(app: $0.app, endpoint: $0.endpoint, direction: $0.direction, interface: $0.interface)
            }
            let old = cached?.engine(previewing: before) ?? RuleEngine(before)
            let new = cached?.engine(previewing: after) ?? RuleEngine(after, reusing: old)
            return ImpactPreview.compute(old: old, new: new, recent: recent, open: open, now: now)
        }.value
    }
}
