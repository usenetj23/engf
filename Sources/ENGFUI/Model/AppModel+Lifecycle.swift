import AppKit
import ENGFCore
import os

extension AppModel {

    static let maxHiddenFlows = FilterLimits.hiddenFlows

    func handle(_ event: ConnectionEvent) {
        switch event {
        case .opened(var c):
            let hidden = isHidden(c.app)
            let kept = hidden ? hiding(c) : c
            let seenBefore = hiddenFlowIDs[c.id] != nil
            if hidden {
                if hiddenFlowIDs.count >= Self.maxHiddenFlows { forgetEndedHiddenFlows() }
                hiddenFlowIDs[c.id] = kept.id
            }
            let isNew = flows[kept.id] == nil
            if var existing = flows[kept.id] {
                existing.connectionCount += kept.connectionCount
                existing.state = kept.state; existing.verdict = kept.verdict; existing.isLive = kept.isLive
                let startedBy = existing.app.path == kept.app.path ? existing.app.startedByPath : nil
                existing.app = kept.app
                if existing.app.startedByPath == nil { existing.app.startedByPath = startedBy }
                existing.lastSeen = kept.lastSeen; existing.establishedAt = kept.establishedAt ?? existing.establishedAt; existing.pid = hidden ? nil : kept.pid ?? existing.pid
                flows[kept.id] = existing
            } else {
                var added = kept
                if !hidden, added.endpoint.geo == nil { added.endpoint.geo = geoIP?.lookup(ip: added.endpoint.ip) }
                flows[kept.id] = added
                if !hidden { c = added }
            }
            checkProgramChange(c.app)
            if !hidden {
                if c.isDenied, isChangedProgram(c.app) {
                    c.verdict.reason += " (\(Self.changedProgramReason))"
                    flows[kept.id]?.verdict = c.verdict
                }
            }
            if !hidden { watchIfNew(c.app, since: c.firstSeen) }
            ledger.record(app: c.app, at: c.lastSeen, connections: c.connectionCount, denied: c.isDenied ? c.connectionCount : 0)
            if isLateReport(c) {
                flowTraffic.record([], opened: [kept.id: c.connectionCount], at: c.lastSeen)
            } else {
                accumulatedOpenings[kept.id, default: 0] += c.connectionCount
            }
            if clock().timeIntervalSince(c.lastSeen) > Self.detectorWindow { skipInDetectors(c.connectionCount, of: kept.id) }
            if c.isDenied { blockedSinceTick = true }
            noteMatch(c.verdict, count: c.connectionCount, at: c.lastSeen)
            if let pid = c.pid, hasUntilQuitRule(for: c.app) { watchProcess(pid, of: c.app) }
            flowChanged(kept.id)
            if c.app.startedByPath == nil, let pid = c.pid { c.app.startedByPath = ResponsibleProcess.executable(for: pid) }
            if !hidden { pendingLog.append(Self.logEntry(c, readsParents: isNew)) }
            if !hidden { suggestRule(for: c) }
            if hidden ? !seenBefore : isNew { runExtras(for: c); noticeDecision(c) }
            if !hidden { noteRecordingActivity(kept, at: kept.firstSeen) }
        case .traffic(let original, let sent, let recv, let at):
            let id = storedID(original)
            guard var c = flows[id] else { return }
            c.bytesSent &+= sent; c.bytesReceived &+= recv; c.lastSeen = at; c.isLive = true
            noteRecordingActivity(c, at: at)
            if c.state == .closed { c.state = c.endpoint.transport == .tcp ? .established : .datagram }
            flows[id] = c
            let moved = accumulatedByFlow[id]
            accumulatedByFlow[id] = RuleRate(up: (moved?.up ?? 0) + Double(sent), down: (moved?.down ?? 0) + Double(recv))
            if let ruleID = c.verdict.matchedRuleID {
                accumulatedRuleOut[ruleID, default: 0] += Double(sent)
                accumulatedRuleIn[ruleID, default: 0] += Double(recv)
            }
            movedFlowIDs.insert(id)
        case .closed(let original, let at):
            let id = storedID(original)
            guard var c = flows[id] else { return }
            let sharedAndBusy = id != original && hiddenRowHasOtherFlows(id, except: original)
            hiddenFlowIDs[original] = nil
            c.isLive = sharedAndBusy; c.lastSeen = at
            if c.state == .established || c.state == .datagram { c.state = .closed }
            flows[id] = c
            flowChanged(id)
        case .appTerminated(let appID, _):
            appDidQuit(appID: appID)
        case .alertWithdrawn(let id):
            alertQueue?.withdraw(id: id)
        case .dnsCommand(let found):
            noteDNSCommand(found)
        case .inspected(let report):
            noteInspection(report)
        case .routed(let original, let outcome):
            noteRoute(outcome, forFlow: original)
        case .configurationFault(let fault):
            noteConfigurationFault(fault)
        case .configurationReverted(let notice):
            noteRevert(notice)
        case .suspect(let found):
            noteSuspect(found)
        }
    }

    func flowChanged(_ id: String) { dirtyFlowIDs.insert(id) }

    func handle(_ t: TrafficSampleEvent) {
        ledger.record(app: t.app, at: t.at, bytesIn: t.bytesIn, bytesOut: t.bytesOut)
        accumulatedIn += Double(t.bytesIn); accumulatedOut += Double(t.bytesOut)
        accumulatedByApp[t.app.id, default: 0] += Double(t.bytesIn + t.bytesOut)
    }

    func countMatch(of ruleID: UUID, at date: Date) {
        let pending = pendingRuleMatches[ruleID]
        pendingRuleMatches[ruleID] = (count: (pending?.count ?? 0) + 1, at: max(pending?.at ?? date, date))
    }

    private static let detectorWindow: TimeInterval = 60

    private func skipInDetectors(_ count: Int, of id: String) {
        patternCursors[id]?.count += count
        rateCursors[id]?.count += count
    }

    private func noteMatch(_ verdict: Verdict, count: Int, at date: Date) {
        if let id = verdict.matchedRuleID {
            let pending = pendingRuleMatches[id]
            pendingRuleMatches[id] = (count: (pending?.count ?? 0) + count, at: max(pending?.at ?? date, date))
        } else if let id = verdict.matchedBlocklistID, date >= Calendar.current.startOfDay(for: clock()) {
            pendingBlocklistMatches[id, default: 0] += count
        }
    }

    func applyMatchCounts() {
        guard !pendingRuleMatches.isEmpty || !pendingBlocklistMatches.isEmpty else { return }
        recordMatches(ofRules: pendingRuleMatches, ofBlocklists: pendingBlocklistMatches)
        pendingRuleMatches.removeAll(keepingCapacity: true)
        pendingBlocklistMatches.removeAll(keepingCapacity: true)
    }

    func refreshConnections() {
        let changed = isTotalled ? flows.changed : []
        guard let list = flows.refreshedList() else { return }
        if isTotalled { totals.put(changed) }
        connections = list
        searchHistory.keep(only: list)
        dataVersion &+= 1
    }

    func rebuildConnections() {
        isTotalled = false
        refreshConnections()
    }

    private func recordFlowHistory(seconds: Double, updatesWindows: Bool) {
        guard monitorShowsHistory else {
            if !flowHistoryRecorder.isEmpty { flowHistoryRecorder = FlowHistory() }
            if !flowHistory.isEmpty { flowHistory = [:] }
            return
        }
        if flowHistoryRecorder.add(accumulatedByFlow, seconds: seconds), updatesWindows, flowHistory != flowHistoryRecorder.slots {
            flowHistory = flowHistoryRecorder.slots
        }
    }

    private func recordFlowTraffic(at now: Date) {
        guard !accumulatedByFlow.isEmpty || !accumulatedOpenings.isEmpty else { return }
        if flowTrafficSince == nil, !accumulatedByFlow.isEmpty {
            flowTrafficSince = now
            persist(.setting(StoreKey.flowTrafficSince, String(now.timeIntervalSince1970)))
        }
        if flowCountsSince == nil {
            flowCountsSince = now
            persist(.setting(StoreKey.flowCountsSince, String(now.timeIntervalSince1970)))
        }
        flowTraffic.record(accumulatedByFlow.map { ($0.key, UInt64(max(0, $0.value.down)), UInt64(max(0, $0.value.up))) },
                           opened: accumulatedOpenings, at: now)
        accumulatedOpenings.removeAll(keepingCapacity: true)
    }

    func secondTick(_ n: Int) {
        let now = Date()
        pollCall(tick: n)
        if n % 20 == 0 {
            applySchedules(at: now)
            noteOpenSchedules(at: now)
        }
        updateAudience()
        let updatesWindows = audience == .window || n % Audience.unseenSeconds == 0
        let dt = max(0.25, now.timeIntervalSince(lastTick))
        lastTick = now
        let inRate = accumulatedIn / dt, outRate = accumulatedOut / dt
        let rates = accumulatedByApp.mapValues { $0 / dt }
        if updatesWindows {
            if liveInRate != inRate { liveInRate = inRate }
            if liveOutRate != outRate { liveOutRate = outRate }
            if appRates != rates { appRates = rates }
        }
        recentFlowBytes.append((accumulatedByFlow, dt))
        if recentFlowBytes.count > 3 { recentFlowBytes.removeFirst() }
        let window = recentFlowBytes.reduce(0) { $0 + $1.seconds }
        var perFlow: [String: RuleRate] = [:]
        for second in recentFlowBytes {
            for (id, moved) in second.bytes {
                let sum = perFlow[id]
                perFlow[id] = RuleRate(up: (sum?.up ?? 0) + moved.up / window, down: (sum?.down ?? 0) + moved.down / window)
            }
        }
        if updatesWindows, flowRates != perFlow { flowRates = perFlow }
        recordFlowHistory(seconds: dt, updatesWindows: updatesWindows)
        recordFlowTraffic(at: now)
        accumulatedByFlow.removeAll(keepingCapacity: true)
        var ruleRateMap: [UUID: RuleRate] = [:]
        for (id, out) in accumulatedRuleOut { ruleRateMap[id] = RuleRate(up: out / dt, down: accumulatedRuleIn[id, default: 0] / dt) }
        for (id, down) in accumulatedRuleIn where ruleRateMap[id] == nil { ruleRateMap[id] = RuleRate(up: 0, down: down / dt) }
        if ruleRates != ruleRateMap { ruleRates = ruleRateMap }
        accumulatedRuleIn.removeAll(keepingCapacity: true); accumulatedRuleOut.removeAll(keepingCapacity: true)
        let itemTick = n % max(1, settings.menuBarItem.updateSeconds) == 0
        itemInterval.add(received: accumulatedIn, sent: accumulatedOut, seconds: dt)
        var itemRate = RatePoint(received: inRate, sent: outRate)
        if itemTick {
            let average = itemInterval.take()
            if settings.menuBarItem.sampling == .intervalAverage { itemRate = average }
            if menuBarInRate != itemRate.received { menuBarInRate = itemRate.received }
            if menuBarOutRate != itemRate.sent { menuBarOutRate = itemRate.sent }
        }
        let showsBlocked = audience == .menuBar && blockedSinceTick && settings.menuBarItem.blocked
        let flashes = settings.menuBarItem.blockedFlash != .off && blockedSinceTick && !isBlockedFlashing
        if isBlockedFlashing != flashes { isBlockedFlashing = flashes }
        blockedSinceTick = false
        if settings.menuBarItem.graph == .fiveMinutes {
            if itemTick || speedHistory.count != MenuBarItemImage.barCount {
                let moment = clock()
                let points = MenuBarItemImage.fiveMinutes(ledger.series(.m5, now: moment), now: moment)
                if speedHistory != points { speedHistory = points }
            }
        } else if !settings.menuBarItem.drawsHistory {
            if !speedHistory.isEmpty { speedHistory = [] }
        } else if itemTick {
            speedHistory.append(itemRate)
            if speedHistory.count > MenuBarItemImage.historyLength { speedHistory.removeFirst() }
        }
        accumulatedIn = 0; accumulatedOut = 0; accumulatedByApp.removeAll(keepingCapacity: true)
        if updatesWindows { updateWindows() } else if showsBlocked { refreshConnections() }
        if n % 60 == 0 { cellMinute &+= 1 }
        if n % 60 == 0, rules.contains(where: { if case .until = $0.lifetime { true } else { false } }) { clockMinute &+= 1 }
        resetDailyCounters(now: clock())
        finishRecordingIfDue(now: clock())
        publishWidgetSnapshot(now: clock(), inRate: inRate, outRate: outRate)
        if n % 5 == 0 {
            flushDirtyState(counters: n % 60 == 0)
            updateTrafficLists(now: now)
            refreshDataLimits(now: clock())
        }
        if n % 60 == 0 { housekeeping(now) }
    }

    func housekeeping(_ now: Date) {
        checkCityDatabaseUpdate(now: now)
        checkCountryDatabaseUpdate(now: now)
        refreshDueBlocklists(now: now)
        Task { [weak self] in await self?.reloadChangedImportedBlocklists() }
        endLearningIfDue(now: now)
        keepDailyBackupIfDue(now: now)
        runScheduledReportIfDue(now: now)
        extendTrackerBlocks()
        checkThreatIntelligence(now: now)
        pollTripwires(now: now)
        refreshDoHListIfDue(now: now)
        refreshFlawListsIfDue(now: now)
        refreshNewServerWatches()
        pruneExtraRuns(now: now)
        if alertFeedback.prune(before: now.addingTimeInterval(-AlertFeedbackLedger.markLifetime)) > 0 {
            persistAlertFeedback()
        }
        if findingReviews.prune(before: now.addingTimeInterval(-FindingReviewLedger.markLifetime)) > 0 {
            persistFindingReviews()
        }
        if offenseLedger.prune(before: now.addingTimeInterval(-offenseLedger.policy.lookback)) > 0 {
            persistOffenseLedger()
        }
        refreshSecurityIntelligence(now: now)
        refreshLANDevices(now: now)
        lanBonjour.advance()
        endExpiredRules(at: now)
        finishNewAppWatches(now: now)
        ledger.rollUp(now: now)
        let rolledUp = ledger.takeDirty()
        let cutoffs = ledger.prune(now: now, retention: TrafficRetention(historyDays: settings.historyRetentionDays))
        persist(.prune(now: now, retentionDays: settings.historyRetentionDays, cutoffs: cutoffs, rolledUp: rolledUp))
        let flowCutoffs = FlowTraffic.cutoffs(now: now, days: settings.historyRetentionDays)
        flowTraffic.prune(before: flowCutoffs)
        persist(.pruneFlowTraffic(flowCutoffs))
        tlsPosture.prune(now: now)
        persist(.pruneEvidence(now: now, retentionDays: settings.evidenceRetentionDays))
        let keep = now.addingTimeInterval(-Double(max(1, settings.historyRetentionDays)) * 86_400)
        refreshConnections()
        let kept = connectionsSince(keep).count
        guard kept < connections.count else { return }
        let old = connections[kept...].map(\.id)
        for id in old { flows[id] = nil; dirtyFlowIDs.remove(id); movedFlowIDs.remove(id) }
        if isTotalled { totals.remove(ids: old); isTotalled = !totals.isMostlyForgotten }
        refreshConnections()
    }

    static func logEntry(_ c: Connection, readsParents: Bool = false) -> LogEntry {
        var entry = LogEntry(c)
        guard readsParents, entry.startedFrom.isEmpty, let pid = c.pid,
              let started = ProcessChain.startTime(of: pid), started <= c.firstSeen.addingTimeInterval(Self.startTimeSlack) else { return entry }
        entry.startedFrom = ProcessChain.parents(of: pid)
        return entry
    }

    static let startTimeSlack: TimeInterval = 1
}
