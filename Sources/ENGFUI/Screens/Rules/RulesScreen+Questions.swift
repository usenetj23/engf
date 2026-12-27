import ENGFCore
import SwiftUI

extension RulesScreen {
    func askingQuestions(_ content: some View) -> some View {
        content
            .confirmationDialog(deleteTitle(pendingDelete), isPresented: $pendingDelete.isPresent(), titleVisibility: .visible,
                                presenting: pendingDelete) { request in
                Button(request.confirmTitle, role: .destructive) { performDelete(request) }
                Button("Cancel", role: .cancel, action: {})
            } message: { _ in
                Text("This can’t be undone.")
            }
            .confirmationDialog("Import “\(pendingImport?.fileName ?? "")”?", isPresented: $pendingImport.isPresent(), titleVisibility: .visible,
                                presenting: pendingImport) { item in
                if item.ruleFile != nil {
                    Button("Import") { runImport(item, mode: .merge) }
                } else {
                    Button("Merge with Existing Rules") { runImport(item, mode: .merge) }
                    Button("Replace All Rules", role: .destructive) { runImport(item, mode: .replace) }
                }
                Button("Cancel", role: .cancel, action: {})
            } message: { item in
                Text(item.summary)
            }
            .alert(separatorPrompt?.title ?? "", isPresented: $separatorPrompt.isPresent(), presenting: separatorPrompt) { prompt in
                TextField("Name", text: $separatorName)
                Button("OK") { commitSeparatorPrompt(prompt) }
                Button("Cancel", role: .cancel, action: {})
            }
            .confirmationDialog("Switch to Top to Bottom?", isPresented: $topToBottomChange.isPresent(), titleVisibility: .visible,
                                presenting: topToBottomChange) { _ in
                Button("Switch") { model.setTopToBottom(true) }
                Button("Cancel", role: .cancel, action: {})
            } message: { changed in
                Text("The first rule from the top that matches will decide. Recorded connections that would be decided differently: \(changed) of \(model.connections.count).")
            }
            .alert("Import Finished", isPresented: $importResult.isPresent()) {
                Button("OK", role: .cancel, action: {})
            } message: {
                Text(importResult ?? "")
            }
    }
}

extension RulesScreen.DeleteRequest {
    var confirmTitle: String { ids.count == 1 ? "Delete Rule" : "Delete \(ids.count) Rules" }
}

extension SeparatorPrompt {
    var title: String {
        if case .new = self { "New Separator" } else { "Rename Separator" }
    }
}

extension PendingImport {
    var summary: String {
        if let file = ruleFile {
            let allow = file.rules.count(where: { $0.action == .allow })
            let priority = file.rules.count(where: { $0.isPriority })
            let lists = blocklistCount > 0 ? ", plus \(blocklistCount) \(blocklistCount == 1 ? "blocklist" : "blocklists") distilled from its list rules" : ""
            return "Rule file: \(ruleCount) \(ruleCount == 1 ? "rule" : "rules") in one group (\(allow) allow, \(priority) priority)\(lists). Rules you already have are skipped."
        }
        return "The file has \(ruleCount) \(ruleCount == 1 ? "rule" : "rules") in \(groupCount) \(groupCount == 1 ? "group" : "groups"). "
            + "Merging keeps your rules and adds the ones you don’t have yet. Replacing deletes every current rule and group first, "
            + "and takes the file’s separators and rule evaluation."
    }
}
