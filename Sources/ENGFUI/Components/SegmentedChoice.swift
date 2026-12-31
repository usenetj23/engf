import SwiftUI

struct SegmentedChoice<Value: Hashable>: View {
    let title: String
    @Binding var selection: Value
    let options: [(Value, String)]
    @State private var refusals = 0

    init(title: String, selection: Binding<Value>, options: [(Value, String)]) {
        self.title = title
        _selection = selection
        self.options = options
    }

    var body: some View {
        Picker(title, selection: Binding(get: { selection }, set: choose)) {
            ForEach(options, id: \.0) { value, name in Text(name).tag(value) }
        }
        .pickerStyle(.segmented)
        .id("\(title) \(refusals)")
    }

    private func choose(_ value: Value) {
        selection = value
        if selection != value { refusals += 1 }
    }
}
