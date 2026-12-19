import AppKit
import ENGFCore
import SwiftUI

nonisolated extension Blocklist {
    var sourceTitle: String {
        switch source {
        case .remote: "Subscription"
        case .imported: "Local file"
        case .builtIn: "Built in"
        }
    }

    var sourceSymbol: String {
        switch source {
        case .remote: "link"
        case .imported: "doc.text"
        case .builtIn: "shield.checkered"
        }
    }

    private var isFailing: Bool { isEnabled && lastError != nil }

    var statusTitle: String { isFailing ? "Update failed" : status.title }

    var statusTone: TagLabel.Tone {
        guard !isFailing else { return .warning }
        return switch status {
        case .on: .success
        case .reportOnly: .info
        case .off: .neutral
        }
    }

    var importedFileURL: URL? {
        guard case .imported(let path) = source else { return nil }
        return URL(fileURLWithPath: path)
    }

    var updatedText: String { Formatting.shortDate(updatedAt) }

    static func shown(_ lists: [Blocklist], search: String) -> [Blocklist] {
        let needle = search.trimmingCharacters(in: .whitespaces)
        return lists
            .filter { list in needle.isEmpty || [list.name, list.location, list.sourceTitle, list.summary].contains { $0.localizedCaseInsensitiveContains(needle) } }
            .sorted { $0.sortOrder < $1.sortOrder }
    }

    func removalConsequences(exceptions: Int) -> String {
        var sentences = ["Its \(Formatting.count(entryCount)) entries stop blocking and the list is removed from all profiles.",
                         remoteURL != nil ? "eNGF stops downloading it." : "Your original file isn’t touched."]
        if exceptions > 0 { sentences.append("\(exceptions) exception \(exceptions == 1 ? "rule stays" : "rules stay") in Rules.") }
        return sentences.joined(separator: " ")
    }
}

enum BlocklistKindsCache {
    private struct Known {
        let count: Int
        let updatedAt: Date
        let kinds: String
    }

    private static var known: [UUID: Known] = [:]

    static func kinds(for list: Blocklist) -> String {
        guard !list.entries.isEmpty else { return "Empty" }
        if let earlier = known[list.id], earlier.count == list.entries.count, earlier.updatedAt == list.updatedAt { return earlier.kinds }
        let kinds = list.containedKinds
        known[list.id] = Known(count: list.entries.count, updatedAt: list.updatedAt, kinds: kinds)
        return kinds
    }
}

extension AppModel {
    private func blocklist(_ id: UUID) -> Blocklist? { blocklists.first { $0.id == id } }

    func blocklistStatusBinding(_ id: UUID) -> Binding<BlocklistStatus> {
        Binding { self.blocklist(id)?.status ?? .off } set: { self.setBlocklistStatus(id, $0, by: .window) }
    }

    func blocklistDNSAnswerBinding(_ id: UUID) -> Binding<BlocklistDNSAnswer?> {
        Binding { self.blocklist(id)?.dnsAnswer } set: { self.setBlocklistDNSAnswer(id, $0, by: .window) }
    }

    func blocklistScopeBinding(_ id: UUID) -> Binding<BlocklistScope> {
        Binding { self.blocklist(id)?.scope ?? .allApps } set: { scope in
            guard let index = self.blocklists.firstIndex(where: { $0.id == id }), self.blocklists[index].scope != scope else { return }
            self.blocklists[index].scope = scope
            self.persist(.blocklist(self.blocklists[index], withEntries: false))
            self.pushConfiguration()
        }
    }

    func presentBlocklistException(for list: Blocklist, query: String) {
        guard let group = defaultGroup else {
            return fail("No rule group", "Create a rule group first, then add the exception.")
        }
        guard let server = ServerMatcher(exceptionQuery: query) else {
            return fail("Can’t add an exception", "“\(query)” is not a valid domain or address.")
        }
        let exception = Rule(action: .allow, condition: RuleCondition(server: server), groupID: group.id, exceptionForBlocklistID: list.id)
        openRuleEditor(RuleEditorRequest(rule: exception, isNew: true, context: "Exception to the blocklist “\(list.name)”"))
    }

    func refreshBlocklistReportingErrors(_ id: UUID) {
        Task {
            await refreshBlocklist(id)
            if let list = blocklist(id), let reason = list.lastError { fail("Couldn’t update “\(list.name)”", reason) }
        }
    }
}

nonisolated extension ServerMatcher {
    init?(exceptionQuery query: String) {
        let text = query.trimmingCharacters(in: .whitespaces).lowercased()
        if let range = CIDR(text) {
            self = .cidr(range)
        } else if DomainName.isValid(text) {
            self = .host(DomainName.normalize(text))
        } else {
            return nil
        }
    }
}

enum BlocklistCommand: CaseIterable {
    case revealFile, update, export, remove

    func isOffered(by list: Blocklist) -> Bool {
        switch self {
        case .revealFile: list.importedFileURL != nil
        case .update: list.remoteURL != nil
        case .export: true
        case .remove: !list.isBuiltIn
        }
    }
}

struct BlocklistCommandButton: View {
    @Environment(AppModel.self) private var model
    let command: BlocklistCommand
    let list: Blocklist
    var isMenuItem = false
    var onRemove: (UUID) -> Void

    private var isUpdating: Bool { model.refreshingBlocklistIDs.contains(list.id) }

    private var title: String {
        switch command {
        case .revealFile: "Reveal Source File in Finder"
        case .update: isUpdating && !isMenuItem ? "Updating…" : "Update Now"
        case .export: "Export Entries…"
        case .remove: "Remove List…"
        }
    }

    private var symbol: String {
        switch command {
        case .revealFile: "folder"
        case .update: "arrow.clockwise"
        case .export: "square.and.arrow.up"
        case .remove: "trash"
        }
    }

    var body: some View {
        let role: ButtonRole? = command == .remove ? .destructive : nil
        Group {
            if isMenuItem {
                Button(title, role: role, action: run)
            } else {
                Button(title, systemImage: symbol, role: role, action: run)
            }
        }
        .disabled(command == .update ? isUpdating : command == .export && list.entries.isEmpty)
    }

    private func run() {
        switch command {
        case .revealFile: BlocklistFiles.reveal(list, model: model)
        case .update: model.refreshBlocklistReportingErrors(list.id)
        case .export: BlocklistFiles.exportEntries(of: list, model: model)
        case .remove: onRemove(list.id)
        }
    }
}

@MainActor enum BlocklistFiles {
    static func chooseFiles() -> [URL] {
        let panel = NSOpenPanel()
        panel.title = "Import Blocklist"
        panel.message = "Choose text files with one domain, address or range per line. eNGF reads them as data only."
        panel.prompt = "Import"
        (panel.canChooseFiles, panel.canChooseDirectories, panel.allowsMultipleSelection) = (true, false, true)
        guard panel.runVisibly() == .OK else { return [] }
        return panel.urls
    }

    static func exportEntries(of list: Blocklist, model: AppModel) {
        let panel = NSSavePanel()
        panel.title = "Export Entries"
        let stem = (list.name as NSString).deletingPathExtension
        panel.nameFieldStringValue = "\(stem).txt"
        panel.canCreateDirectories = true
        guard panel.runVisibly() == .OK, let destination = panel.url else { return }
        do {
            try model.exportBlocklist(list.id, to: destination)
        } catch {
            model.fail("Couldn’t export “\(list.name)”", error.localizedDescription)
        }
    }

    static func reveal(_ list: Blocklist, model: AppModel) {
        guard let file = list.importedFileURL else { return }
        if FileManager.default.fileExists(atPath: file.path) {
            NSWorkspace.shared.activateFileViewerSelecting([file])
        } else {
            model.fail("File not found", "“\(file.path)” has been moved or deleted. The list keeps working from the entries eNGF already imported.")
        }
    }
}
