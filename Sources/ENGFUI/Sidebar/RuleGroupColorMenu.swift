import SwiftUI
import ENGFCore

struct RuleGroupColorMenu: View {
    @Environment(AppModel.self) private var model
    let group: RuleGroup

    var body: some View {
        Menu(tr("Color"), systemImage: "paintpalette") {
            Picker(tr("Color"), selection: Binding(get: { group.color }, set: recolor)) {
                ForEach(GroupColor.allCases, id: \.self) { color in
                    Text(color.title).tag(color)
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

extension GroupColor {
    var title: String {
        switch self {
        case .blue: tr("Blue")
        case .purple: tr("Purple")
        case .orange: tr("Orange")
        case .gray: tr("Gray")
        case .green: tr("Green")
        case .red: tr("Red")
        case .teal: tr("Teal")
        case .pink: tr("Pink")
        case .indigo: tr("Indigo")
        case .yellow: tr("Yellow")
        case .mint: tr("Mint")
        case .cyan: tr("Cyan")
        case .brown: tr("Brown")
        case .coral: tr("Coral")
        case .lime: tr("Lime")
        case .navy: tr("Navy")
        case .maroon: tr("Maroon")
        case .lavender: tr("Lavender")
        case .olive: tr("Olive")
        case .sand: tr("Sand")
        }
    }
}
