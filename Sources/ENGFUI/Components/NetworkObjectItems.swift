import SwiftUI
import ENGFCore

struct NetworkObjectItems: View {
    @Environment(AppModel.self) private var model
    let drafts: [NetworkObjectDraft]
    var ask: ((NetworkObjectRequest) -> Void)?

    init(drafts: [NetworkObjectDraft], ask: ((NetworkObjectRequest) -> Void)? = nil) {
        self.drafts = drafts
        self.ask = ask
    }

    init(entries: [String]) { self.init(drafts: entries.map { NetworkObjectDraft(name: "", entry: $0) }) }

    var body: some View {
        ForEach(drafts.filter { $0.kind != nil }) { draft in
            if let object = model.networkObject(for: draft.entry) {
                Button(tr("Show “\(object.name)” in Network Objects"), systemImage: "rectangle.3.group") { model.showNetworkObject(object.id) }
            } else {
                Button(tr("Add \(draft.entry) to Network Objects…"), systemImage: "plus.rectangle.on.rectangle") {
                    let request = NetworkObjectRequest(drafts: [model.objectDraft(draft.entry, name: draft.name)])
                    if let ask { ask(request) } else { model.askForNetworkObjects(request) }
                }
            }
        }
    }
}

struct NetworkObjectsItem: View {
    @Environment(AppModel.self) private var model
    let drafts: [NetworkObjectDraft]
    var ask: ((NetworkObjectRequest) -> Void)?

    var body: some View {
        let unique = drafts.reduce(into: [NetworkObjectDraft]()) { kept, draft in
            if !kept.contains(where: { $0.entry == draft.entry }) { kept.append(draft) }
        }
        let missing = unique.filter { $0.kind != nil && model.networkObject(for: $0.entry) == nil }
        if unique.count < 2 || missing.count == 1 {
            NetworkObjectItems(drafts: unique.count < 2 ? unique : missing, ask: ask)
        } else if !missing.isEmpty {
            Button(tr("Add \(missing.count) Servers to Network Objects…"), systemImage: "plus.rectangle.on.rectangle") {
                let request = NetworkObjectRequest(drafts: missing)
                if let ask { ask(request) } else { model.askForNetworkObjects(request) }
            }
        }
    }
}
