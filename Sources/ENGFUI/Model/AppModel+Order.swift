import Foundation
import ENGFCore

extension AppModel {
    public var isTopToBottom: Bool { evaluationOrder != nil }

    var orderReading: LiveSetup.Reading? { isLoaded ? wholeReading : nil }
    private var wholeReading: LiveSetup.Reading { LiveSetup.Reading(lists: blocklists.map(\.id), held: heldOrderIDs) }

    private func covers(missingIn order: [UUID], anew: Set<UUID> = []) -> LiveSetup.Covers {
        LiveSetup.covers(of: rules, missingIn: order, anew: anew, hostGroups: hostGroups)
    }

    func changeOrder(_ command: LiveSetup.Command) -> Bool {
        if case .done = changeSetup([command], mayLoosen: { true }, isPart: true) { return true }
        return false
    }

    private func ordered(_ wanted: LiveSetup.Wanted, else other: [UUID]) -> [UUID] {
        do { return try liveSetup.ordered(wanted, reading: wholeReading) } catch {
            log.error("an order could not be worked out: \(String(describing: error), privacy: .public)")
            return other
        }
    }

    private var orderBefore: [UUID] {
        let first = Set(rules.filter(\.goesFirst).map(\.id))
        return savedOrder ?? RuleEngine.precedenceOrder(rules: rules.map { RuleFolding.standingForItsList($0, in: hostGroups) }, blocklists: blocklists).filter { !first.contains($0) }
    }

    var startingOrder: [UUID] {
        let before = orderBefore
        return ordered(.start(from: before, covers(missingIn: before)), else: before)
    }

    func restoredOrder(_ order: [UUID]) -> [UUID] { ordered(.restored(order, covers(missingIn: order)), else: order) }

    func keeping(_ former: [UUID], in order: [UUID]) -> [UUID] { ordered(.keep(former: former, in: order), else: order) }

    public func setTopToBottom(_ on: Bool, by origin: ChangeOrigin = .user) {
        guard on != isTopToBottom else { return }
        let last = evaluationOrder, before = on ? orderBefore : []
        guard changeSetup([on ? .startOrder(from: before, covers(missingIn: before)) : .stopOrder], by: origin, isPart: true) else { return }
        orderHistory = []
        if let last { savedOrder = keeping(savedOrder ?? [], in: last) }
    }

    func connectionsChangedByTopToBottom() -> Int {
        var now = engineConfiguration
        now.monitorOnly = false
        var next = now
        next.order = startingOrder
        let before = engineAside(for: now), after = engineAside(for: next)
        return connections.count { c in
            let request = ConnectionRequest(c)
            return before.evaluate(request).action != after.evaluate(request).action
        }
    }

    func reconcileOrder(anew: Set<UUID> = []) {
        guard isLoaded, let order = evaluationOrder else { return }
        if changeOrder(.reconcile(anew: anew, covers(missingIn: order, anew: anew))) { return }
        let known = Set(order).subtracting(anew), here = Set(rules.map(\.id) + blocklists.map(\.id)), new = rules.filter { !known.contains($0.id) }
        show(order: new.filter { $0.action == .deny }.map(\.id) + order.filter { !anew.contains($0) && (here.contains($0) || heldOrderIDs.contains($0)) }
            + blocklists.map(\.id).filter { !known.contains($0) } + new.filter { $0.action != .deny }.map(\.id))
    }

    static let endOfList = UUID(uuidString: "00000000-0000-0000-0000-0000000e0d0d")!

    func place(of separator: UUID) -> UUID? {
        if let place = separatorPlaces[separator] { return place }
        guard ruleSeparators.first(where: { $0.id == separator })?.automatic == .temporary else { return nil }
        return evaluationOrder?.first
    }

    @discardableResult
    func moveInOrder(_ ids: [UUID], before target: UUID?, separator: UUID?, by origin: ChangeOrigin = .user) -> Bool {
        guard isTopToBottom, ids.contains(where: { !isHeldByState($0) || section($0) == separator }) else { return true }
        return rememberingOrder { changeSetup([.move(ids, before: target, section: separator)], by: origin, isPart: true) }
    }

    func moveSeparatorBlock(_ separatorID: UUID, before target: UUID?) {
        guard isTopToBottom else { return }
        rememberingOrder { changeSetup([.moveSection(separatorID, before: target)], by: .user, isPart: true) }
    }

    func placeOnTop(_ rule: Rule?) {
        guard let rule, let order = evaluationOrder, !changeOrder(.placeOnTop(rule.id)) else { return }
        show(order: [rule.id] + order.filter { $0 != rule.id })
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
            separatorPlaces = last.places
            reconcileOrder()
        }
    }

    var completeSavedOrder: [UUID]? {
        guard let saved = savedOrder, !isTopToBottom else { return savedOrder }
        return keeping(saved, in: startingOrder)
    }

    func rememberPlaces(of renamed: [UUID: UUID]) {
        orderHistory = orderHistory.map { snapshot in
            OrderSnapshot(order: Self.order(snapshot.order, with: renamed), separators: snapshot.separators.map { $0.holding(renamed) },
                          places: snapshot.places.mapValues { renamed[$0] ?? $0 })
        }
        separatorPlaces = separatorPlaces.mapValues { renamed[$0] ?? $0 }
        if ruleSeparators.contains(where: { $0.holding(renamed) != $0 }) { changeSeparators { $0 = $0.holding(renamed) } }
    }

    static func order(_ order: [UUID], with renamed: [UUID: UUID]) -> [UUID] {
        order.flatMap { id in renamed[id].map { [$0, id] } ?? [id] }
    }

    @discardableResult
    private func rememberingOrder(_ move: () -> Bool) -> Bool {
        let before = evaluationOrder.map { OrderSnapshot(order: $0, separators: ruleSeparators, places: separatorPlaces) }
        guard move(), let before else { return false }
        if before.separators != ruleSeparators { persistSeparators() }
        if before.separators != ruleSeparators || before.order != evaluationOrder || before.places != separatorPlaces {
            orderHistory = (orderHistory + [before]).suffix(Self.orderHistoryLimit)
        }
        return true
    }

    private static let orderHistoryLimit = 50

    func section(_ id: UUID) -> UUID? {
        (rule(id: id).map { ruleSeparators.holder(for: $0) } ?? ruleSeparators.holder(of: id))?.id
    }

    func rulesChangingAutomaticSection(from old: [Rule]) -> Set<UUID> {
        let offered = Set(ruleSeparators.compactMap(\.automatic))
        guard !offered.isEmpty else { return [] }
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
