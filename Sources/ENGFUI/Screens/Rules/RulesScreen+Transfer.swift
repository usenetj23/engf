import AppKit
import ENGFCore
import SwiftUI
import UniformTypeIdentifiers

struct PendingImport: Identifiable {
    let id = UUID()
    let data: Data
    let fileName: String
    let ruleCount: Int
    let groupCount: Int
    var blocklistCount = 0
    var ruleFile: RuleFileImport.Result?

    static func archive(_ archive: RulesArchive, data: Data, named name: String) -> PendingImport {
        PendingImport(data: data, fileName: name, ruleCount: archive.rules.count, groupCount: archive.groups.count)
    }

    static func ruleFile(_ file: RuleFileImport.Result, data: Data, named name: String) -> PendingImport {
        PendingImport(data: data, fileName: name, ruleCount: file.rules.count, groupCount: 1,
                      blocklistCount: file.blocklists.count(where: \.isBlocklist), ruleFile: file)
    }
}

extension RulesScreen {
    func dropOnTable(at offset: Int, payloads: [String], rows: [RuleRow]) {
        if offersSeparators, model.automaticSeparator(draggedAs: RuleDrag.ids(from: payloads)) != nil { return }
        guard canReorder, let last = rows.last else { return }
        let dropped = RuleDrag.ids(from: payloads).compactMap(model.rule(id:))
        if dropped.isEmpty { return }
        let target = rows.indices.contains(offset) ? rows[offset].rule : nil
        let groupID = (target ?? last.rule).groupID
        guard let group = model.group(id: groupID) else { return }
        for rule in dropped where rule.groupID != groupID { model.moveRule(rule.id, toGroup: groupID) }
        let moving = Set(dropped.map(\.id))
        let members = model.rules(in: group)
        let from = IndexSet(members.indices.filter { moving.contains(members[$0].id) })
        if from.isEmpty { return }
        let to = target.flatMap { place in members.firstIndex { $0.id == place.id } } ?? members.count
        model.moveRules(in: group, fromOffsets: from, toOffset: to)
    }

    func chooseImport() {
        var types: [UTType] = [.json]
        if let lsrules = UTType(filenameExtension: "lsrules") { types.append(lsrules) }
        guard let url = runPanel(NSOpenPanel(), title: tr("Import Rules"),
                                 message: tr("Choose an eNGF rules archive or a JSON rule file (.lsrules)."), types: types) else { return }
        Task { await prepareImport(from: url) }
    }

    func prepareImport(from url: URL) async {
        let name = url.lastPathComponent
        do {
            let data = try await Self.readRuleFile(at: url)
            pendingImport = RuleFileImport.looksLikeRuleFile(data)
                ? .ruleFile(try RuleFileImport.parse(data), data: data, named: name)
                : .archive(try RulesArchive.decode(data), data: data, named: name)
        } catch {
            report(error, as: tr("Can’t import “\(name)”"))
        }
    }

    private nonisolated static func readRuleFile(at url: URL) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            if let size = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize, size > RuleFileImport.maxBytes {
                throw RulesArchive.ImportError.tooLarge
            }
            return try Data(contentsOf: url)
        }
        .value
    }

    func runImport(_ item: PendingImport, mode: RulesImportMode) {
        do {
            importResult = try item.ruleFile.map(importedRuleFile) ?? importedArchive(item.data, mode: mode)
            selection = []
        } catch {
            report(error, as: tr("Can’t import “\(item.fileName)”"))
        }
    }

    private func importedRuleFile(_ parsed: RuleFileImport.Result) throws -> String {
        let summary = try model.importRuleFile(parsed)
        var parts = [tr("\(summary.addedRules) rules added")]
        if summary.addedBlocklists > 0 { parts.append(tr("\(summary.addedBlocklists) blocklists with \(summary.listEntries) entries")) }
        if summary.updatedBlocklists > 0 { parts.append(tr("\(summary.updatedBlocklists) lists refreshed")) }
        if summary.skippedRules > 0 { parts.append(tr("\(summary.skippedRules) skipped (already present or unmappable)")) }
        var text = parts.joined(separator: ", ")
        if !summary.warnings.isEmpty {
            text += "\n\n" + summary.warnings.prefix(3).map(shown).joined(separator: "\n")
            if summary.warnings.count > 3 { text += "\n" + tr("…and \(summary.warnings.count - 3) more") }
        }
        return text + Localization.fullStop
    }

    private func importedArchive(_ data: Data, mode: RulesImportMode) throws -> String {
        let summary = try model.importRules(from: data, mode: mode)
        var parts = [summary.addedGroups > 0 ? tr("\(summary.addedRules) rules added in \(summary.addedGroups) new groups")
                                             : tr("\(summary.addedRules) rules added")]
        if summary.skippedRules > 0 { parts.append(tr("\(summary.skippedRules) skipped because you already have them")) }
        return parts.joined(separator: Localization.comma) + Localization.fullStop + (summary.evaluationNote.map { " " + $0 } ?? "")
    }

    func exportRules(only ids: Set<UUID>? = nil) {
        if let ids, !hasExportableRule(ids) { return }
        let data: Data
        do { data = try model.exportRulesJSON(only: ids) } catch { return report(error, as: tr("Can’t export rules")) }
        let panel = NSSavePanel()
        panel.nameFieldStringValue = ids.map { ids in RuleExportName.fileName(for: orderedRules(ids)) } ?? "eNGF Rules.json"
        panel.canCreateDirectories = true
        guard let url = runPanel(panel, title: tr("Export Rules"), message: tr("Rules that last only until quit or restart are not included."),
                                 types: [.json]) else { return }
        do { try data.write(to: url, options: .atomic) } catch { report(error, as: tr("Can’t save “\(url.lastPathComponent)”")) }
    }

    func copyRulesJSON(_ rules: [Rule]) {
        let ids = Set(rules.map(\.id))
        guard hasExportableRule(ids) else { return }
        do {
            let data = try model.exportRulesJSON(withStatistics: false, only: ids)
            guard let text = String(data: data, encoding: .utf8) else { return }
            let board = NSPasteboard.general
            board.clearContents()
            board.setString(text, forType: .string)
        } catch {
            model.lastError = ModelError(title: tr("Can’t copy rules"), message: error.localizedDescription)
        }
    }

    private func hasExportableRule(_ ids: Set<UUID>) -> Bool {
        guard orderedRules(ids).contains(where: { !$0.lifetime.endsWithSession }) else {
            model.lastError = ModelError(title: tr("Nothing to export"),
                                         message: tr("Rules that last only until quit, logout or restart are not exported."))
            return false
        }
        return true
    }

    private func report(_ error: any Error, as title: String) {
        model.lastError = ModelError(title: title, message: error.localizedDescription)
    }

    private func runPanel(_ panel: NSSavePanel, title: String, message: String, types: [UTType]) -> URL? {
        panel.title = title
        panel.message = message
        panel.allowedContentTypes = types
        return panel.runVisibly() == .OK ? panel.url : nil
    }
}
