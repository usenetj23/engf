import ENGFCore
import SwiftUI

extension RulesScreen {
    func askingQuestions(_ content: some View) -> some View {
        content
            .confirmationDialog(deleteTitle(pendingDelete), isPresented: $pendingDelete.isPresent(), titleVisibility: .visible,
                                presenting: pendingDelete) { request in
                Button(request.confirmTitle, role: .destructive) { performDelete(request) }
                Button(tr("Cancel"), role: .cancel, action: {})
            } message: { _ in
                Text(tr("This can’t be undone."))
            }
            .confirmationDialog(tr("Import “\(pendingImport?.fileName ?? "")”?"), isPresented: $pendingImport.isPresent(), titleVisibility: .visible,
                                presenting: pendingImport) { item in
                if item.ruleFile != nil {
                    Button(tr("Import")) { runImport(item, mode: .merge) }
                } else {
                    Button(tr("Merge with Existing Rules")) { runImport(item, mode: .merge) }
                    Button(tr("Replace All Rules"), role: .destructive) { runImport(item, mode: .replace) }
                }
                Button(tr("Cancel"), role: .cancel, action: {})
            } message: { item in
                Text(item.summary)
            }
            .alert(separatorPrompt?.title ?? "", isPresented: $separatorPrompt.isPresent(), presenting: separatorPrompt) { prompt in
                TextField(tr("Name"), text: $separatorName)
                Button(tr("OK")) { commitSeparatorPrompt(prompt) }
                Button(tr("Cancel"), role: .cancel, action: {})
            }
            .confirmationDialog(tr("Switch to Top to Bottom?"), isPresented: $topToBottomChange.isPresent(), titleVisibility: .visible,
                                presenting: topToBottomChange) { _ in
                Button(tr("Switch")) { model.setTopToBottom(true) }
                Button(tr("Cancel"), role: .cancel, action: {})
            } message: { changed in
                Text(tr("The first rule from the top that matches will decide. Recorded connections that would be decided differently: \(changed) of \(model.connections.count)."))
            }
            .alert(tr("Import Finished"), isPresented: $importResult.isPresent()) {
                Button(tr("OK"), role: .cancel, action: {})
            } message: {
                Text(importResult ?? "")
            }
    }
}

extension RulesScreen.DeleteRequest {
    var confirmTitle: String { ids.count == 1 ? tr("Delete Rule") : tr("Delete \(ids.count) Rules") }
}

extension SeparatorPrompt {
    var title: String {
        if case .new = self { tr("New Separator") } else { tr("Rename Separator") }
    }
}

extension PendingImport {
    var summary: String {
        if let file = ruleFile {
            let allow = file.rules.count(where: { $0.action == .allow })
            let priority = file.rules.count(where: { $0.isPriority })
            if blocklistCount > 0 {
                return tr("Rule file: \(ruleCount) rules in one group (\(allow) allow, \(priority) priority), plus \(blocklistCount) blocklists distilled from its list rules. Rules you already have are skipped.")
            }
            return tr("Rule file: \(ruleCount) rules in one group (\(allow) allow, \(priority) priority). Rules you already have are skipped.")
        }
        return tr("The file has \(ruleCount) rules in \(groupCount) groups. ")
            + tr("Merging keeps your rules and adds the ones you don’t have yet. Replacing deletes every current rule and group first, and takes the file’s separators and rule evaluation.")
    }
}
