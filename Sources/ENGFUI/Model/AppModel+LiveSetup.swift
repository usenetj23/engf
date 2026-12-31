import Foundation
import ENGFCore

extension AppModel {
    enum SetupOutcome {
        case done(left: [LiveSetup.Left])
        case declined
        case refused(message: String?)
    }

    struct SetupConfirmation: Sendable {
        let kinds: [LiveSetup.Kind], revision: Int64
    }

    @discardableResult
    func changeSetup(_ commands: [LiveSetup.Command], by origin: ChangeOrigin, raisesProtection: Bool = false, isPart: Bool = false, first: () -> Void = {}) -> Bool {
        leftByChange(commands, by: raisesProtection ? .app : origin, isPart: isPart, first: first) != nil
    }

    func changeRules(_ command: LiveSetup.Command, by origin: ChangeOrigin, first: () -> Void = {}) -> [LiveSetup.Left]? {
        leftByChange([command], by: origin, isPart: true, first: first)
    }

    private func leftByChange(_ commands: [LiveSetup.Command], by origin: ChangeOrigin, isPart: Bool, first: () -> Void) -> [LiveSetup.Left]? {
        switch changeSetup(commands, mayLoosen: { permitsChange(by: origin) }, isPart: isPart, first: first) {
        case .done(let left): return left
        case .refused(let message?): fail(tr("Couldn’t save changes"), message)
        case .declined, .refused(nil): break
        }
        return nil
    }

    func putRules(_ wanted: [Rule]) {
        put(RuleTightening.withoutDoubles(wanted, now: clock()), over: rules, show: show(rules:))
    }

    func put<Item: LiveSetupItem & Equatable>(_ wanted: [Item], over former: [Item], joins: Bool = false, show: ([Item]) -> Void) {
        var seen = Set<UUID>()
        let next = wanted.filter { seen.insert($0.id).inserted }
        let known = Dictionary(former.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let changed = next.filter { known[$0.id] != $0 }, gone = former.map(\.id).filter { !seen.contains($0) }, order = next.map(\.id)
        let isMoved = former.map(\.id).filter(seen.contains) + order.filter { known[$0] == nil } != order
        guard !changed.isEmpty || !gone.isEmpty || isMoved else { return }
        guard !isSetupLost else { return show(next) }
        let answer = Result { try liveSetup.run([.put(changed, gone: gone, order: isMoved ? order : nil, joins: joins)], now: clock(), isShown: true, reading: orderReading, mayLoosen: { true }) }
        guard case .success(.done(let changes, _, _)) = answer else {
            log.error("the setup did not take an edit: \(String(describing: answer), privacy: .public)")
            loseSetup()
            return show(next)
        }
        show(next)
        self.show(changes)
        assert(isSetupLost || isShown(Item.kind) && isOrderShown, "the window shows something else than the library has")
    }

    func changeSetup(_ commands: [LiveSetup.Command], mayLoosen: () -> Bool, isPart: Bool = false, first: () -> Void = {}) -> SetupOutcome {
        guard !isSetupLost else { return .refused(message: tr("Quit eNGF and open it again.")) }
        do {
            switch try liveSetup.run(commands, now: clock(), reading: orderReading, mayLoosen: mayLoosen) {
            case .done(let changes, let reachesFilter, let left):
                first()
                show(changes)
                if !isPart { persistSetup(changes.kinds) }
                assert(changes.kinds.allSatisfy(isShown) && isOrderShown, "the window shows another setup than the library has")
                if reachesFilter, !isPart { pushConfiguration() }
                return .done(left: left)
            case .declined, .outdated: return .declined
            case .refused(let why, _, _):
                log.notice("a change of the setup was refused: \(why.rawValue, privacy: .public)")
                let message: String? = switch why {
                case .tooLong: tr("The name is too long.")
                case .tooMany: tr("There are too many of them.")
                case .unreadable, .missing, .present, .newer, .inUse, .invalid: nil
                }
                return .refused(message: message)
            }
        } catch {
            return findSetupAgain(after: error, isPart: isPart, first: first)
        }
    }

    private func findSetupAgain(after error: any Error, isPart: Bool, first: () -> Void) -> SetupOutcome {
        log.error("an answer of the setup could not be read: \(String(describing: error), privacy: .public)")
        guard let state = try? liveSetup.state() else {
            loseSetup()
            return .refused(message: tr("Quit eNGF and open it again."))
        }
        guard state.schedules != schedules || state.portGroups != portGroups || state.appGroups != appGroups
            || state.hostGroups != hostGroups || state.rules != rules || state.groups != groups || state.profiles != profiles
            || state.separators != ruleSeparators || isOrderOther(than: state) else { return .refused(message: nil) }
        first()
        show((try? liveSetup.state()) ?? state, Set(LiveSetup.Kind.allCases))
        guard !isPart else { return .done(left: []) }
        persistSetup(Set(LiveSetup.Kind.allCases))
        pushConfiguration()
        return .done(left: [])
    }

    private func isOrderOther(than state: LiveSetup.State) -> Bool { state.layout.order?.ids != evaluationOrder || state.layout.places != separatorPlaces }

    private func loseSetup() {
        isSetupLost = true
        unsavedReason = tr("Quit eNGF and open it again.")
    }

    private var isOrderShown: Bool { liveSetup.isShown(order: evaluationOrder, places: separatorPlaces) }

    private func isShown(_ kind: LiveSetup.Kind) -> Bool {
        switch kind {
        case .schedules: liveSetup.isShown(as: schedules)
        case .portGroups: liveSetup.isShown(as: portGroups)
        case .appGroups: liveSetup.isShown(as: appGroups)
        case .hostGroups: liveSetup.isShown(as: hostGroups)
        case .rules: liveSetup.isShown(as: rules)
        case .groups: liveSetup.isShown(as: groups)
        case .profiles: liveSetup.isShown(as: profiles)
        case .separators: liveSetup.isShown(as: ruleSeparators)
        }
    }

    func checkSetup() {
        guard !isSetupLost else { return }
        let shown = [LiveSetup.Kind.schedules: schedules.count, .portGroups: portGroups.count, .appGroups: appGroups.count, .hostGroups: hostGroups.count, .rules: rules.count,
                     .groups: groups.count, .profiles: profiles.count, .separators: ruleSeparators.count]
        guard shown.contains(where: { liveSetup.count($0) != $1 }) || !isOrderShown, let state = try? liveSetup.state() else { return }
        log.fault("the window showed another setup than the library has")
        show(state, Set(LiveSetup.Kind.allCases))
        pushConfiguration()
    }


    func takeSaved(_ kind: LiveSetup.Kind, _ saved: Data, count: Int) throws {
        switch liveSetup.load(kind, saved, now: clock()) {
        case .done: break
        case .waiting: return
        case .unreadable: throw SetupNotTaken()
        }
        guard liveSetup.count(kind) == count else {
            _ = liveSetup.load(kind, Data("[]".utf8), now: clock())
            throw SetupNotTaken()
        }
        show(try liveSetup.state(), [kind])
    }

    private struct SetupNotTaken: Error {}

    func persistSetup(_ kinds: Set<LiveSetup.Kind>) {
        if kinds.contains(.hostGroups) { saveUnsavedFold() }
        guard !kinds.isEmpty, let unwritten = unwrittenSetup() else { return }
        for kind in [LiveSetup.Kind.schedules, .portGroups, .hostGroups] where kinds.contains(kind) {
            guard let key = kind.settingKey, let text = unwritten.settings[kind] else { continue }
            persist(.setting(key, text), confirming: SetupConfirmation(kinds: [kind], revision: unwritten.revision))
        }
        guard kinds.contains(.appGroups), !unwritten.appGroups.isEmpty || !unwritten.deletedAppGroups.isEmpty else { return }
        persist(.appGroups(unwritten.appGroups, deleting: unwritten.deletedAppGroups), confirming: SetupConfirmation(kinds: [.appGroups], revision: unwritten.revision))
    }

    func persistSetupList(_ kind: LiveSetup.Kind) {
        guard let key = kind.settingKey else { return }
        if unwrittenSetup()?.settings[kind] != nil { return persistSetup([kind]) }
        if let shown = shownText(kind) { persist(.setting(key, shown)) }
    }

    private func shownText(_ kind: LiveSetup.Kind) -> String? {
        let saved = switch kind {
        case .schedules: try? JSONEncoder().encode(schedules)
        case .portGroups: try? JSONEncoder().encode(portGroups)
        case .hostGroups: try? JSONEncoder().encode(hostGroups)
        case .appGroups, .rules, .groups, .profiles, .separators: Data?.none
        }
        return saved.map { String(decoding: $0, as: UTF8.self) }
    }

    func hostGroupsToSave() -> (text: String, confirming: SetupConfirmation?)? {
        if let unwritten = unwrittenSetup(), let text = unwritten.settings[.hostGroups] {
            return (text, SetupConfirmation(kinds: [.hostGroups], revision: unwritten.revision))
        }
        return shownText(.hostGroups).map { ($0, nil) }
    }

    func unwrittenSetup() -> LiveSetup.Unwritten? {
        guard !isSetupLost else { return nil }
        do { return try liveSetup.unwritten() } catch {
            log.error("what waits to be saved could not be read: \(String(describing: error), privacy: .public)")
            loseSetup()
            return nil
        }
    }

    func setupSaved(_ write: SetupConfirmation) {
        for kind in write.kinds { liveSetup.written(kind, write.revision) }
    }
}

extension LiveSetup.Kind {
    var settingKey: String? {
        switch self { case .schedules: StoreKey.schedules; case .portGroups: StoreKey.portGroups; case .hostGroups: StoreKey.hostGroups; case .appGroups, .rules, .groups, .profiles, .separators: nil }
    }

    init?(settingKey: String) {
        guard let kind = Self.allCases.first(where: { $0.settingKey == settingKey }) else { return nil }
        self = kind
    }
}
