import AppKit
import ENGFCore
import SwiftUI

struct NVDRows: View {
    @Environment(AppModel.self) private var model
    let release: ProgramRelease

    static var notice: String { tr("This product uses the NVD API but is not endorsed or certified by the NVD.") }

    private var candidates: NVDCandidates? { model.nvdCandidates[release.key] }
    private var isBusy: Bool { model.nvdBusy.contains(release.key) }
    private var canAsk: Bool { release.isPublic && (release.version != nil || release.engine != nil) }

    var body: some View {
        let own = model.nvd.answer(for: release), engine = release.engine.flatMap(model.nvd.answer(for:))
        KeyValueRow(tr("Version"), shown(release.title))
        if let version = release.version { ownRows(own, version: version) } else { KeyValueRow(tr("Known flaws"), tr("Cannot be checked, the version is unknown")) }
        if let engine = release.engine {
            KeyValueRow(tr("Built on"), engine.title)
            if let answer = model.nvd.answer(for: engine) { NVDAnswerRows(label: tr("Flaws in \(engine.name)"), answer: answer) }
        }
        if let problem = model.nvdProblems[release.key] { Text(problem).foregroundStyle(Theme.attention).fixedSize(horizontal: false, vertical: true) }
        if canAsk {
            HStack(spacing: Theme.Spacing.s) {
                Button(own == nil && engine == nil ? tr("Check Online") : tr("Check Again"), systemImage: "ladybug") { Task { await model.checkOnline(release) } }
                    .controlSize(.small).disabled(isBusy).help(help)
                if isBusy { ProgressView().controlSize(.small) }
            }
        }
        if [own, engine].contains(where: { $0?.sources.contains(.nvd) == true }) { Text(Self.notice).font(.caption).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true) }
    }

    @ViewBuilder private func ownRows(_ answer: OnlineFlaws?, version: String) -> some View {
        if let answer {
            NVDAnswerRows(label: tr("Known flaws"), answer: answer)
        } else if let candidates, model.nvd.product(of: release) == nil {
            KeyValueRow(tr("Known flaws"), candidates.all.isEmpty ? tr("NVD does not know this program") : tr("Not checked, choose the product"))
        } else {
            KeyValueRow(tr("Known flaws"), release.isPublic ? tr("Not checked") : tr("Cannot be checked, not a public package"))
        }
        if release.product == nil, model.nvd.products[release.key] != nil || candidates?.all.isEmpty == false { productRow }
    }

    private var productRow: some View {
        KeyValueRow(tr("Entry")) {
            Menu(model.nvd.products[release.key]?.title ?? tr("Choose…")) {
                ForEach(candidates?.all ?? []) { product in
                    Button(product.title) { Task { await model.chooseNVDProduct(product, for: release) } }
                }
                if model.nvd.products[release.key] != nil {
                    Divider()
                    Button(tr("Look Up Again")) { Task { await model.chooseNVDProduct(nil, for: release) } }
                }
            }
            .controlSize(.small).fixedSize().disabled(isBusy)
            .help(tr("Which entry of the database this program is"))
        }
    }

    private var help: String {
        let sent = [release.version == nil ? nil : release.title, release.engine?.title].compactMap(\.self)
        let subject = sent.count == 2 ? tr("\(sent[0]) and \(sent[1])") : sent.first ?? ""
        let hasPackage = release.package != nil || release.engine?.package != nil
        return hasPackage
            ? tr("Ask NVD, the public database of known flaws of the United States (services.nvd.nist.gov), and OSV, that of Google with the advisories of GitHub (api.osv.dev), about \(subject). They receive that name and version and nothing else about this Mac.")
            : tr("Ask NVD, the public database of known flaws of the United States (services.nvd.nist.gov) about \(subject). It receives that name and version and nothing else about this Mac.")
    }
}

private struct NVDAnswerRows: View {
    let label: String
    let answer: OnlineFlaws
    @State private var showsAll = false

    private static let shownFlaws = 5

    private var count: String {
        if answer.count == 0, answer.open == 0 {
            return answer.sources.contains(.nvd) ? tr("None listed") : tr("None at OSV, not checked at NVD")
        }
        let found = answer.open == 0 ? String(answer.count)
            : answer.count == 0 ? tr("\(answer.open) may apply") : tr("\(answer.count) and \(answer.open) that may apply")
        return answer.isPart ? tr("\(found), there are more") : found
    }

    var body: some View {
        KeyValueRow(label) { Text(count).foregroundStyle(answer.count > 0 ? AnyShapeStyle(Theme.attention) : AnyShapeStyle(.primary)) }
        ForEach(showsAll ? answer.flaws : Array(answer.flaws.prefix(Self.shownFlaws))) { FlawRow(flaw: $0) }
        if answer.flaws.count > Self.shownFlaws {
            Button(showsAll ? tr("Show Fewer") : answer.flaws.count < answer.count + answer.open ? tr("Show the First \(answer.flaws.count)") : tr("Show All \(answer.flaws.count)")) { showsAll.toggle() }
                .controlSize(.small)
        }
        ForEach(answer.answers, id: \.source) { KeyValueRow(tr("Checked at \($0.source.rawValue)"), $0.checkedAt.formatted(date: .abbreviated, time: .shortened)) }
    }
}

extension ProgramMark {
    var tag: CellContent.Part { .tag(tr("\(count) flaws"), color: NSColor(isExploited ? Theme.problem : Theme.attention)) }
    var help: String { isExploited ? tr("\(count) known flaws, used in attacks") : tr("\(count) known flaws") }
}

extension View {
    func programMarks(of apps: [AppIdentity]) -> some View { modifier(ProgramMarksRefresh(apps: apps)) }
}

private struct ProgramMarksRefresh: ViewModifier {
    @Environment(AppModel.self) private var model
    let apps: [AppIdentity]

    private struct Inputs: Hashable { let paths: Set<String>, lists: Date?, isOn: Bool, answers: Int, hour: Int }

    func body(content: Content) -> some View {
        content.task(id: Inputs(paths: Set(apps.map(\.path)), lists: model.flawLists.updatedAt, isOn: model.settings.checksKnownFlaws, answers: model.nvdRevision,
                                hour: model.cellMinute / 60)) { await model.refreshProgramMarks(of: apps) }
    }
}
