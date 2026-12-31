import SwiftUI
import AppKit
import ENGFCore

nonisolated struct BenchmarkRow: Identifiable, Sendable {
    let id: String
    let title: String
    let cis: String
    let level: String
    let state: MacBenchmarkState?
    let summary: String
    let children: [BenchmarkRow]

    var isSection: Bool { state == nil }
}

struct MacBenchmarkSection: View {
    @Environment(AppModel.self) private var model
    @Binding var selection: String?
    let showInspector: () -> Void
    @State private var levelFilter = LevelFilter.all
    @State private var stateFilter = StateFilter.all
    @State private var collapsed: Set<String> = []
    @State private var sortOrder: [KeyPathComparator<BenchmarkRow>] = []
    @AppStorage("engf.benchmark.columnLayout") private var storedColumns = Data()

    var body: some View {
        VStack(spacing: 0) {
            header
                .padding(.horizontal, Theme.Spacing.screen)
                .padding(.bottom, Theme.Spacing.s)
            if let report = model.macBenchmark {
                list(report)
            } else {
                ContentUnavailableView(model.macBenchmarkRunning ? tr("Reading the settings of this Mac") : tr("Not checked yet"), systemImage: "checklist")
                    .frame(maxHeight: .infinity)
            }
        }
        .task { if model.macBenchmark == nil { model.checkMacBenchmark() } }
    }

    private var header: some View {
        HStack(alignment: .center, spacing: Theme.Spacing.l) {
            if let report = model.macBenchmark {
                ForEach(MacBenchmarkLevel.allCases, id: \.self) { level in scoreView(report.score(level), level: level) }
            }
            Spacer(minLength: Theme.Spacing.s)
            PillSegmented(selection: $levelFilter, options: LevelFilter.allCases.map { ($0, $0.title) }, accessibilityLabel: tr("Level"))
                .fixedSize()
            Picker(tr("State"), selection: $stateFilter) {
                ForEach(StateFilter.allCases) { Text($0.title).tag($0) }
            }
            .pickerStyle(.menu)
            .labelsHidden()
            .fixedSize()
            .help(tr("Show the recommendations in one state"))
            if model.macBenchmarkRunning { ProgressView().controlSize(.small) }
            Button(tr("Check Again")) { model.checkMacBenchmark() }
                .fixedSize()
                .disabled(model.macBenchmarkRunning || model.macBenchmarkReader == nil)
                .help(tr("Read the settings of this Mac again. Nothing is changed."))
        }
    }

    private func scoreView(_ score: MacBenchmarkScore, level: MacBenchmarkLevel) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            Text(level.title).font(.caption.weight(.semibold)).foregroundStyle(.secondary)
            HStack(alignment: .firstTextBaseline, spacing: Theme.Spacing.xs) {
                Text(score.percent.map { "\($0)%" } ?? tr("No score")).font(.title2.weight(.semibold)).tabularNumbers()
                    .foregroundStyle(Self.color(score.percent)).fixedSize()
                Text(Self.scoreDetail(score)).font(.caption).foregroundStyle(.secondary).tabularNumbers().lineLimit(1)
            }
        }
        .accessibilityElement(children: .combine)
        .help(tr("Passed out of the recommendations that could be read. Those that need administrator rights or could not be read count neither way."))
    }

    static func scoreDetail(_ score: MacBenchmarkScore) -> String {
        score.unreadable > 0 ? tr("\(score.passed) of \(score.checked) passed, \(score.unreadable) not read") : tr("\(score.passed) of \(score.checked) passed")
    }

    static func color(_ percent: Int?) -> Color {
        guard let percent else { return .secondary }
        return percent >= 75 ? Theme.allowed : percent >= 45 ? Theme.attention : Theme.denied
    }

    private func list(_ report: MacBenchmarkReport) -> some View {
        let rows = Self.rows(report, level: levelFilter, state: stateFilter)
        return OutlineTable(rows: rows, children: \.children, opens: \.isSection, columns: columns,
                            expanded: Set(rows.map(\.id)).subtracting(collapsed),
                            setExpanded: { id, open in if open { collapsed.remove(id) } else { collapsed.insert(id) } },
                            selection: $selection.asSet(), sortOrder: $sortOrder, layout: $storedColumns.columnLayout(),
                            accessibilityLabel: tr("Recommendations"),
                            open: { row in
                                if row.isSection {
                                    if collapsed.contains(row.id) { collapsed.remove(row.id) } else { collapsed.insert(row.id) }
                                } else { showInspector() }
                            })
            .overlay {
                if rows.isEmpty { ContentUnavailableView(tr("No recommendations match this filter"), systemImage: "line.3.horizontal.decrease.circle") }
            }
    }

    static func rows(_ report: MacBenchmarkReport, level: LevelFilter, state: StateFilter) -> [BenchmarkRow] {
        var bySection: [Int: [BenchmarkRow]] = [:]
        for check in report.checks {
            guard let reference = check.reference(for: report.benchmark), level.includes(reference.level) else { continue }
            let checkState = report.state(of: check)
            guard state.includes(checkState) else { continue }
            bySection[reference.section ?? 0, default: []].append(
                BenchmarkRow(id: check.id, title: check.title, cis: reference.cis, level: String(reference.level), state: checkState,
                             summary: shown(report.results[check.id]?.observed ?? ""), children: []))
        }
        return bySection.keys.sorted().compactMap { number in
            guard let children = bySection[number] else { return nil }
            let passed = children.count { $0.state == .pass }, checked = children.count { $0.state == .pass || $0.state == .fail }
            return BenchmarkRow(id: "section-\(number)", title: "\(number) \(report.sectionNames[String(number)] ?? "")", cis: "", level: "", state: nil,
                                summary: checked == 0 ? "" : tr("\(passed) of \(checked) passed"), children: children)
        }
    }

    private var columns: [OutlineColumn<BenchmarkRow>] {
        [
            OutlineColumn(id: "recommendation", title: tr("Recommendation"), ideal: 320, min: 180, isFixed: true, order: nil) { row in
                row.isSection ? .text(row.title, font: .semibold) : .text(row.title, help: row.title)
            },
            OutlineColumn(id: "cis", title: "CIS", ideal: 84, min: 60, order: nil) { .text($0.cis, color: .secondaryLabelColor, font: .monospaced) },
            OutlineColumn(id: "level", title: tr("Level"), ideal: 44, min: 36, order: nil) { .text($0.level, color: .secondaryLabelColor) },
            OutlineColumn(id: "state", title: tr("State"), ideal: 150, min: 90, order: nil) { row in
                guard let state = row.state else { return .text(row.summary, color: .secondaryLabelColor) }
                return CellContent(parts: [.tag(state.title, color: NSColor(Self.tone(state)))], help: row.summary.isEmpty ? nil : row.summary,
                                   label: state.title)
            },
            OutlineColumn(id: "found", title: tr("Found##value"), ideal: 220, min: 80, isShownByDefault: false, order: nil) {
                .text($0.isSection ? "" : $0.summary, color: .secondaryLabelColor, help: $0.summary.isEmpty ? nil : $0.summary)
            },
        ]
    }

    static func tone(_ state: MacBenchmarkState) -> Color {
        switch state {
        case .pass: Theme.allowed
        case .fail: Theme.denied
        case .needsAdmin, .notReadable: Theme.attention
        case .notApplicable, .manual: .secondary
        }
    }

    enum LevelFilter: String, CaseIterable {
        case all, one, two
        var title: String { switch self { case .all: tr("All Levels"); case .one: tr("Level 1"); case .two: tr("Level 2") } }
        func includes(_ level: Int) -> Bool { self == .all || (self == .one) == (level == 1) }
    }

    enum StateFilter: String, CaseIterable, Identifiable {
        case all, failed, passed, unreadable, manual, notApplicable
        var id: String { rawValue }
        var title: String {
            switch self {
            case .all: tr("All States")
            case .failed: tr("Failed##check")
            case .passed: tr("Passed")
            case .unreadable: tr("Not Read")
            case .manual: tr("Check by Hand")
            case .notApplicable: tr("Not Applicable")
            }
        }
        func includes(_ state: MacBenchmarkState) -> Bool {
            switch self {
            case .all: true
            case .failed: state == .fail
            case .passed: state == .pass
            case .unreadable: state == .needsAdmin || state == .notReadable
            case .manual: state == .manual
            case .notApplicable: state == .notApplicable
            }
        }
    }
}
