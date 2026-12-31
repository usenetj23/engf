import AppKit
import ENGFCore
import SwiftUI

nonisolated extension Blocklist {
    var sourceTitle: String {
        switch source {
        case .remote: tr("Subscription")
        case .imported: tr("Local file")
        case .builtIn: tr("Built in")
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

    var statusTitle: String { isFailing ? tr("Update failed") : status.title }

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
            .filter { list in needle.isEmpty || [list.name, list.location, list.sourceTitle, list.summary, ENGFCore.shown(list.summary)].contains { $0.localizedCaseInsensitiveContains(needle) } }
            .sorted { $0.sortOrder < $1.sortOrder }
    }

    func removalConsequences(exceptions: Int) -> String {
        var sentences = [tr("Its \(entryCount) entries stop blocking and the list is removed from all profiles."),
                         remoteURL != nil ? tr("eNGF stops downloading it.") : tr("Your original file isn’t touched.")]
        if exceptions > 0 { sentences.append(tr("\(exceptions) exception rules stay in Rules.")) }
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
        guard !list.entries.isEmpty else { return tr("Empty") }
        if let earlier = known[list.id], earlier.count == list.entries.count, earlier.updatedAt == list.updatedAt { return earlier.kinds }
        let kinds = list.containedKinds
        known[list.id] = Known(count: list.entries.count, updatedAt: list.updatedAt, kinds: kinds)
        return kinds
    }
}

extension AppModel {
    func blocklist(_ id: UUID) -> Blocklist? { blocklists.first { $0.id == id } }

    func blocklistStatusBinding(_ id: UUID) -> Binding<BlocklistStatus> {
        Binding { self.blocklist(id)?.status ?? .off } set: { self.setBlocklistStatus(id, $0, by: .window) }
    }

    func blocklistDNSAnswerBinding(_ id: UUID) -> Binding<BlocklistDNSAnswer?> {
        Binding { self.blocklist(id)?.dnsAnswer } set: { self.setBlocklistDNSAnswer(id, $0, by: .window) }
    }

    func blocklistScopeBinding(_ id: UUID) -> Binding<BlocklistScope> {
        Binding { self.blocklist(id)?.scope ?? .allApps } set: { self.setBlocklistScope(id, $0, by: .window) }
    }

    func presentBlocklistException(for list: Blocklist, query: String) {
        guard let group = defaultGroup else {
            return fail(tr("No rule group"), tr("Create a rule group first, then add the exception."))
        }
        guard let server = ServerMatcher(exceptionQuery: query) else {
            return fail(tr("Can’t add an exception"), tr("“\(query)” is not a valid domain or address."))
        }
        let exception = Rule(action: .allow, condition: RuleCondition(server: server), groupID: group.id, exceptionForBlocklistID: list.id)
        openRuleEditor(RuleEditorRequest(rule: exception, isNew: true, context: tr("Exception to the blocklist “\(list.name)”")))
    }

    func refreshBlocklistReportingErrors(_ id: UUID) {
        Task {
            await refreshBlocklist(id)
            if let list = blocklist(id), let reason = list.updateProblem { fail(tr("Couldn’t update “\(list.name)”"), ENGFCore.shown(reason)) }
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
        case .revealFile: tr("Reveal Source File in Finder")
        case .update: isUpdating && !isMenuItem ? tr("Updating…") : tr("Update Now")
        case .export: tr("Export Entries…")
        case .remove: tr("Remove List…")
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
        panel.title = tr("Import Blocklist")
        panel.message = tr("Choose text files with one domain, address or range per line. eNGF reads them as data only.")
        panel.prompt = tr("Import")
        (panel.canChooseFiles, panel.canChooseDirectories, panel.allowsMultipleSelection) = (true, false, true)
        guard panel.runVisibly() == .OK else { return [] }
        return panel.urls
    }

    static func exportEntries(of list: Blocklist, model: AppModel) {
        let panel = NSSavePanel()
        panel.title = tr("Export Entries")
        let stem = (list.name as NSString).deletingPathExtension
        panel.nameFieldStringValue = "\(stem).txt"
        panel.canCreateDirectories = true
        guard panel.runVisibly() == .OK, let destination = panel.url else { return }
        do {
            try model.exportBlocklist(list.id, to: destination)
        } catch {
            model.fail(tr("Couldn’t export “\(list.name)”"), error.localizedDescription)
        }
    }

    static func reveal(_ list: Blocklist, model: AppModel) {
        guard let file = list.importedFileURL else { return }
        if FileManager.default.fileExists(atPath: file.path) {
            NSWorkspace.shared.activateFileViewerSelecting([file])
        } else {
            model.fail(tr("File not found"), tr("“\(file.path)” has been moved or deleted. The list keeps working from the entries eNGF already imported."))
        }
    }
}
