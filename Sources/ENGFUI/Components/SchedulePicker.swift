import SwiftUI

struct SchedulePicker: View {
    let title: String
    @Binding var selection: UUID?
    @Environment(AppModel.self) private var model

    var body: some View {
        Picker(title, selection: $selection) {
            Text(tr("None")).tag(UUID?.none)
            ForEach(model.schedules) { Text($0.name).tag(Optional($0.id)) }
            if let selection, !model.schedules.contains(where: { $0.id == selection }) {
                Text(model.scheduleName(selection)).tag(Optional(selection))
            }
        }
    }
}
