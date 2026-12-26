import Foundation
import ENGFCore

extension AppModel {
    public var isTopToBottom: Bool { evaluationOrder != nil }

    var startingOrder: [UUID] {
        let first = Set(rules.filter(\.goesFirst).map(\.id))
        let start = savedOrder ?? RuleEngine.precedenceOrder(rules: rules.map { RuleFolding.standingForItsList($0, in: hostGroups) }, blocklists: blocklists).filter { !first.contains($0) }
        return sinkingKept(EvaluationOrder.reconciled(start, rules: rules, blocklists: blocklists, atTop: isPlacedAtTop, hostGroups: hostGroups,
                                                      section: section, home: place))
    }

    public func setTopToBottom(_ on: Bool, by origin: ChangeOrigin = .user) {
        guard on != isTopToBottom, permitsChange(by: origin) else { return }
        orderHistory = []
        let next = on ? startingOrder : nil
        if !on, let order = evaluationOrder {
            let saved = savedOrder ?? []
            savedOrder = EvaluationOrder.keeping(Set(saved).subtracting(order), of: saved, in: order)
        }
        evaluationOrder = next
        recordPlaces()
    }

    func connectionsChangedByTopToBottom() -> Int {
        var now = engineConfiguration
        now.monitorOnly = false
        var next = now
        next.order = startingOrder
        let before = RuleEngine(now), after = RuleEngine(next, reusing: before)
        return connections.count { c in
            let request = ConnectionRequest(app: c.app, endpoint: c.endpoint, direction: c.direction, interface: c.interface)
            return before.evaluate(request).action != after.evaluate(request).action
        }
    }

    func reconcileOrder() {
        guard isLoaded, let order = evaluationOrder else { return }
        let reconciled = EvaluationOrder.reconciled(order, rules: rules, blocklists: blocklists, atTop: isPlacedAtTop, hostGroups: hostGroups,
                                                    section: section, home: place)
        let next = sinkingKept(EvaluationOrder.keeping(heldOrderIDs, of: order, in: reconciled))
        if next != order { evaluationOrder = next }
        recordPlaces()
    }

    func sinkingKept(_ order: [UUID]) -> [UUID] {
        let separators = Set(ruleSeparators.filter { $0.keepsAtBottom == true }.map(\.id))
        let kept = Set(groups.filter { $0.keepsAtBottom == true }.map(\.id))
        guard !separators.isEmpty || !kept.isEmpty else { return order }
        return EvaluationOrder.sinking(order) { id in
            if let section = section(id) { return separators.contains(section) }
            return rule(id: id).map { kept.contains($0.groupID) && !$0.goesFirst } ?? false
        }
    }

    static let endOfList = UUID(uuidString: "00000000-0000-0000-0000-0000000e0d0d")!

    func place(of separator: UUID) -> UUID? {
        if let place = separatorPlaces[separator] { return place }
        guard ruleSeparators.first(where: { $0.id == separator })?.automatic == .temporary else { return nil }
        return evaluationOrder?.first
    }

    private func recordPlaces() {
        guard let order = evaluationOrder else { return }
        var places = separatorPlaces
        let sections = order.map(section)
        for (i, id) in sections.enumerated() {
            guard let id, i + 1 == order.count || sections[i + 1] != id else { continue }
            places[id] = i + 1 < order.count ? order[i + 1] : Self.endOfList
        }
        setPlaces(places)
    }

    private func setPlaces(_ places: [UUID: UUID]) {
        let known = Set(ruleSeparators.map(\.id))
        let next = places.filter { known.contains($0.key) }
        guard next != separatorPlaces else { return }
        separatorPlaces = next
        guard let data = try? JSONEncoder().encode(next) else { return }
        persist(.setting(StoreKey.separatorPlaces, String(decoding: data, as: UTF8.self)))
    }

    @discardableResult
    func moveInOrder(_ ids: [UUID], before target: UUID?, separator: UUID?, by origin: ChangeOrigin = .user) -> Bool {
        let ids = ids.filter { !isHeldByState($0) || section($0) == separator }
        guard isTopToBottom, !ids.isEmpty else { return true }
        guard permitsChange(by: origin) else { return false }
        rememberOrder()
        assign(ids.filter { section($0) != separator }, toSeparator: separator, by: .app)
        guard let order = evaluationOrder else { return true }
        evaluationOrder = EvaluationOrder.contiguous(EvaluationOrder.moving(Set(ids), before: target, in: order), section: section)
        recordPlaces()
        forgetIfUnchanged()
        return true
    }

    func moveSeparatorBlock(_ separatorID: UUID, before target: UUID?) {
        guard let order = evaluationOrder, permitsChange(by: .user) else { return }
        let members = Set(order.filter { section($0) == separatorID })
        guard target.map({ !members.contains($0) }) ?? true else { return }
        rememberOrder()
        let anchor = target.flatMap { t in section(t).flatMap { s in order.first { section($0) == s } } ?? t }
        if members.isEmpty {
            var places = separatorPlaces
            places[separatorID] = anchor ?? Self.endOfList
            setPlaces(places)
        } else {
            evaluationOrder = EvaluationOrder.moving(members, before: anchor, in: order)
            recordPlaces()
        }
        forgetIfUnchanged()
    }

    func joinInOrder(_ next: [RuleSeparator]) {
        guard let order = evaluationOrder else { return }
        let byID = Dictionary(rules.map { ($0.id, $0) }, uniquingKeysWith: { first, _ in first })
        let section = { (separators: [RuleSeparator], id: UUID) in
            (byID[id].map { separators.holder(for: $0) } ?? separators.holder(of: id))?.id
        }
        evaluationOrder = EvaluationOrder.joining(order, from: { section(ruleSeparators, $0) }, to: { section(next, $0) },
                                                  home: place)
    }

    func placeOnTop(_ rule: Rule?) {
        guard let rule, let order = evaluationOrder, section(rule.id) == nil else { return }
        evaluationOrder = EvaluationOrder.moving([rule.id], before: order.first, in: order)
    }

    @discardableResult
    func ensureDecides(_ rule: Rule?, for request: ConnectionRequest, by origin: ChangeOrigin = .app) -> Bool {
        guard let rule, isTopToBottom, let verdict = evaluateIgnoringPause(request),
              let blocker = verdict.matchedRuleID ?? verdict.matchedBlocklistID, blocker != rule.id,
              (self.rule(id: blocker)?.action ?? .deny) != rule.action, let order = evaluationOrder else { return true }
        guard let own = order.firstIndex(of: rule.id), let other = order.firstIndex(of: blocker), own > other else { return true }
        return moveInOrder([rule.id], before: blocker, separator: section(blocker), by: origin)
    }

    var canUndoOrderChange: Bool { isTopToBottom && !orderHistory.isEmpty }

    func undoOrderChange() {
        guard isTopToBottom, !orderHistory.isEmpty, permitsChange(by: .user), let last = orderHistory.popLast() else { return }
        changeRulesTogether {
            restoreSeparators(last.separators)
            evaluationOrder = last.order
            setPlaces(last.places)
            reconcileOrder()
        }
    }

    var completeSavedOrder: [UUID]? {
        guard let saved = savedOrder, !isTopToBottom else { return savedOrder }
        let complete = startingOrder
        return EvaluationOrder.keeping(Set(saved).subtracting(complete), of: saved, in: complete)
    }

    func rememberPlaces(of renamed: [UUID: UUID]) {
        orderHistory = orderHistory.map { snapshot in
            OrderSnapshot(order: Self.order(snapshot.order, with: renamed), separators: snapshot.separators.map { $0.holding(renamed) },
                          places: snapshot.places.mapValues { renamed[$0] ?? $0 })
        }
        setPlaces(separatorPlaces.mapValues { renamed[$0] ?? $0 })
        if ruleSeparators.contains(where: { $0.holding(renamed) != $0 }) { changeSeparators { $0 = $0.holding(renamed) } }
    }

    static func order(_ order: [UUID], with renamed: [UUID: UUID]) -> [UUID] {
        order.flatMap { id in renamed[id].map { [$0, id] } ?? [id] }
    }

    private func rememberOrder() {
        guard let order = evaluationOrder else { return }
        orderHistory = (orderHistory + [OrderSnapshot(order: order, separators: ruleSeparators, places: separatorPlaces)]).suffix(Self.orderHistoryLimit)
    }

    private func forgetIfUnchanged() {
        if orderHistory.last.map({ $0.order == evaluationOrder && $0.separators == ruleSeparators && $0.places == separatorPlaces }) == true { orderHistory.removeLast() }
    }

    private static let orderHistoryLimit = 50

    func section(_ id: UUID) -> UUID? {
        (rule(id: id).map { ruleSeparators.holder(for: $0) } ?? ruleSeparators.holder(of: id))?.id
    }

    func isPlacedAtTop(_ rule: Rule) -> Bool {
        if rule.isPriority || rule.goesFirst || rule.action == .pass || rule.groupID == Scanners.groupID || rule.groupID == Self.blockedTrackersGroupID { return true }
        guard let separator = ruleSeparators.holder(for: rule), separator.automatic == .temporary else { return false }
        return !(evaluationOrder ?? []).contains { $0 != rule.id && section($0) == separator.id }
    }

    func replaceInOrder(_ ids: Set<UUID>) {
        guard isLoaded, !ids.isEmpty, let order = evaluationOrder else { return }
        evaluationOrder = EvaluationOrder.reconciled(order.filter { !ids.contains($0) }, rules: rules, blocklists: blocklists,
                                                     atTop: isPlacedAtTop, hostGroups: hostGroups, section: section, home: place)
    }

    func rulesChangingAutomaticSection(from old: [Rule]) -> Set<UUID> {
        let offered = Set(ruleSeparators.compactMap(\.automatic))
        guard isTopToBottom, !offered.isEmpty else { return [] }
        let before = Dictionary(old.map { ($0.id, RuleSeparator.Automatic.of($0, among: offered)) }, uniquingKeysWith: { first, _ in first })
        return Set(rules.compactMap { rule in
            guard let was = before[rule.id], was != RuleSeparator.Automatic.of(rule, among: offered) else { return nil }
            return rule.id
        })
    }
}

extension RuleSeparator {
    func holding(_ renamed: [UUID: UUID]) -> RuleSeparator {
        var separator = self
        separator.members.formUnion(members.compactMap { renamed[$0] })
        separator.excluded = excluded.map { $0.union($0.compactMap { renamed[$0] }) }
        return separator
    }
}

struct OrderSnapshot {
    var order: [UUID]
    var separators: [RuleSeparator]
    var places: [UUID: UUID]
}
