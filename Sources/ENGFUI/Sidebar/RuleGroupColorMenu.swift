import SwiftUI
import ENGFCore

struct RuleGroupColorMenu: View {
    @Environment(AppModel.self) private var model
    let group: RuleGroup

    var body: some View {
        Menu("Color", systemImage: "paintpalette") {
            Picker("Color", selection: Binding(get: { group.color }, set: recolor)) {
                ForEach(GroupColor.allCases, id: \.self) { color in
                    Text(color.rawValue.capitalized).tag(color)
                }
            }
            .pickerStyle(.inline)
        }
    }

    private func recolor(_ color: GroupColor) {
        var changed = group
        changed.color = color
        model.updateGroup(changed)
    }
}
