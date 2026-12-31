import AppKit
import ENGFCore
import SwiftUI

struct ProgramFlawsRows: View {
    @Environment(AppModel.self) private var model
    let flaws: ProgramFlaws
    @State private var showsAll = false

    private static let shownFlaws = 5

    var body: some View {
        KeyValueRow(tr("Version"), shown(flaws.program.title))
        if flaws.report == nil {
            KeyValueRow(tr("Known flaws"), flaws.program.version == nil ? tr("Cannot be checked, the version is unknown") : tr("Not checked"))
        }
        if let report = flaws.report {
            if let branch = report.branch {
                if report.isBehind { KeyValueRow(tr("Newest \(branch.name)")) { Text([branch.latest, Self.day(branch.releasedOn)].compactMap(\.self).joined(separator: ", ")) } }
                if branch.hasEnded {
                    KeyValueRow(tr("Support")) { Text(Self.day(branch.endsOn).map { tr("Ended \($0)") } ?? tr("Ended")).foregroundStyle(Theme.attention) }
                } else if let end = Self.day(branch.endsOn) {
                    KeyValueRow(tr("Support"), tr("Until \(end)"))
                }
            }
            KeyValueRow(tr("Known flaws")) {
                if !report.hasList {
                    Text(flaws.program.product.hasList ? tr("List not downloaded yet") : tr("No list covers \(flaws.program.product.title)"))
                } else if report.flaws.isEmpty {
                    Text(tr("None listed"))
                } else {
                    Text(Formatting.count(report.flaws.count)).foregroundStyle(Theme.attention)
                }
            }
            ForEach(showsAll ? report.flaws : Array(report.flaws.prefix(Self.shownFlaws))) { FlawRow(flaw: $0) }
            if report.flaws.count > Self.shownFlaws {
                Button(showsAll ? tr("Show Fewer") : tr("Show All \(report.flaws.count)")) { showsAll.toggle() }.controlSize(.small)
            }
            if let updated = model.flawLists.updatedAt { KeyValueRow(tr("Lists from"), updated.formatted(date: .abbreviated, time: .omitted)) }
        }
        if let command = flaws.updateCommand {
            KeyValueRow(flaws.program.installer.replacesVersion ? tr("Update with") : tr("Install it with")) {
                HStack(spacing: Theme.Spacing.xs) {
                    Text(command).font(.egMonoSmall).textSelection(.enabled).lineLimit(nil).fixedSize(horizontal: false, vertical: true)
                    Button(tr("Copy"), systemImage: "doc.on.doc") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(command, forType: .string)
                    }
                    .labelStyle(.iconOnly).buttonStyle(.borderless).help(tr("Copy the command to run it in Terminal yourself"))
                }
            }
        }
    }

    static func day(_ text: String?) -> String? {
        text.map { text in
            (try? Date(text, strategy: .iso8601.year().month().day()))?.formatted(Date.FormatStyle(date: .abbreviated, time: .omitted, timeZone: .gmt)) ?? text
        }
    }
}

struct FlawRow: View {
    let flaw: FlawReport.Flaw

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.xxs) {
            HStack(spacing: Theme.Spacing.xs) {
                if let page = flaw.page { Link(flaw.id, destination: page).help(tr("Open the public record of this flaw in your browser")) } else { Text(flaw.id) }
                if flaw.isExploited { TagLabel(tr("Used in attacks"), tone: .danger) }
                TagLabel(flaw.severity.title, tone: flaw.severity >= .high ? .warning : .neutral)
                if flaw.mayApply { TagLabel(tr("May apply")) }
            }
            .lineLimit(1)
            if let fixed = flaw.fixedIn { Text(tr("Fixed in \(fixed)")) }
            Text(flaw.summary).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
        }
        .font(.caption)
    }
}

private struct ProgramFlawsContent: View {
    @Environment(AppModel.self) private var model
    let app: AppIdentity
    @State private var check: ProgramCheck?
    @State private var isKeeping = false

    private var containedProgram: AppRef {
        var program = app.ref()
        if let title = check?.flaws?.program.title { program.name = title }
        return program
    }

    private struct Inputs: Hashable { let path: String, code: String?, lists: Date?, isOn: Bool }

    var body: some View {
        VStack(alignment: .leading, spacing: Theme.Spacing.s) {
            if let flaws = check?.flaws, !(check?.isRepeated ?? false) { ProgramFlawsRows(flaws: flaws) }
            if check?.flaws?.isWarning == true {
                Button(tr("Keep to Known Servers…"), systemImage: "lock.shield") { isKeeping = true }
                    .controlSize(.small)
                    .disabled(model.containmentGroup(for: containedProgram) != nil)
                    .help(tr("Make rules that let this program reach only the servers it used in the last 7 days"))
            }
            if let release = check?.asked { NVDRows(release: release) }
            if ProgramRelease.isApple(app) { KeyValueRow(tr("Version"), tr("Updated by Apple, not checked")) }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .task(id: Inputs(path: app.path, code: app.signing.cdhash, lists: model.flawLists.updatedAt, isOn: model.settings.checksKnownFlaws)) {
            let found = await model.programCheck(of: app)
            if !Task.isCancelled { check = found }
        }
        .sheet(isPresented: $isKeeping) { ContainAgentSheet(agent: containedProgram, known: nil) }
    }
}

struct ProgramFlawsCard: View {
    let app: AppIdentity

    var body: some View {
        if app.path.hasPrefix("/") { SectionCard(tr("Version"), symbol: "ladybug.fill") { ProgramFlawsContent(app: app) } }
    }
}

struct ProgramFlawsSection: View {
    let app: AppIdentity

    var body: some View {
        if app.path.hasPrefix("/") { Section(tr("Version")) { ProgramFlawsContent(app: app) } }
    }
}
